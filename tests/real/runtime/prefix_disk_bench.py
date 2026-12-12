"""tests/real/runtime/prefix_disk_bench.py -- NXDB-32: first request after a restart, with and without the disk prefix.

Purpose: measure what the persistent prompt-prefix KV (crates/nexus-runtime/src/prefix_disk.rs, opt-in
`NEXUS_PREFIX_DISK_DIR`) buys an agent that sends the same long system prompt (tool list / template) again after the
server restarts, and check that the answer does not change. Native NEXUS runtime only (no Ollama or llama.cpp).

How: one models folder (the model hard-linked in, shards too) and one prefix folder, both fresh temporary folders.
  Server 1: warm-up, A = system + question 1 (cold), B = system + question 2 (RAM prefix hit; the reuse admits the
            prefix to disk), wait for the background write.
  Server 2 (a restart, same folders): warm-up, C = system + question 1 (served from disk), D = system + question 2.
  Server 3 (a restart WITHOUT the prefix folder): warm-up, E = system + question 1 (cold after a restart).
Every request streams (SSE) at temperature 0; the time to the first streamed chunk is measured client side. The
server's content gate (W5-F6) releases streamed text in windows, so for a short answer the first chunk carries the
whole answer: `first_chunk_s` is then prefill + the answer's tokens, the same work in every row. A, C and E must
give the same text, and B and D the same text.

Inputs: --model PATH (GGUF or .nexus; a split GGUF's other shards are linked in beside it), --prefix-words N (size of
the synthetic agent template), --max-tokens N, --out FILE (JSON). Binary from NEXUS_BIN_DIR (default target/release).
Output: JSON with first-chunk times, texts, equality checks, and the server's /api/ps prefix counters; a printed summary.

Security: talks only to 127.0.0.1 on a free port; the system prompt is synthetic text in this file (no user data);
temperature 0 and a token cap (CWE-400); temporary folders are created with mkdtemp (owner-only) and removed at the
end; the server is always stopped (terminate, then kill after 30 s).

Run: python3 -I tests/real/runtime/prefix_disk_bench.py --model /path/model.gguf --out results.json
"""
import argparse
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import exe  # noqa: E402

TOOL_NAMES = ["search_docs", "read_file", "write_file", "run_tests", "list_dir", "git_diff", "open_issue",
              "query_db", "send_mail", "fetch_url", "translate", "summarize", "schedule", "convert_units"]


def agent_template(words: int) -> str:
    """Deterministic synthetic agent system prompt of about `words` words (rules + tool descriptions)."""
    parts = ["You are a careful coding agent. Follow the rules and use the tools listed below. Answer briefly."]
    i = 0
    while sum(len(p.split()) for p in parts) < words:
        name = TOOL_NAMES[i % len(TOOL_NAMES)]
        parts.append(
            f"Tool {i + 1}: {name}_{i}. Use it when the task needs {name.replace('_', ' ')} for item {i}. "
            f"Arguments: a JSON object with fields path (string), limit (integer from 1 to {10 + i}), and "
            f"reason (string, one sentence). It returns a JSON object with fields ok (boolean) and data. "
            f"Rule {i + 1}: never call {name}_{i} twice with the same arguments; explain failures plainly.")
        i += 1
    return "\n".join(parts)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def link_in(src: Path, dst_dir: Path) -> Path:
    """Hard-links the model (and, for a split GGUF, every shard) into dst_dir; copies across file systems."""
    m = re.match(r"(.*)-(\d{5})-of-(\d{5})\.gguf$", src.name)
    files = [src] if not m else [src.with_name(f"{m.group(1)}-{k:05d}-of-{m.group(3)}.gguf")
                                 for k in range(1, int(m.group(3)) + 1)]
    for f in files:
        try:
            os.link(f, dst_dir / f.name)
        except OSError:
            shutil.copyfile(f, dst_dir / f.name)
    return dst_dir / src.name


def get(port: int, path: str) -> dict:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    c.close()
    return json.loads(body)


def chat(port: int, model: str, messages: list, max_tokens: int) -> dict:
    """One streamed chat request; returns first_chunk_s, total_s and the text."""
    body = json.dumps({"model": model, "messages": messages, "max_tokens": max_tokens, "temperature": 0,
                       "stream": True})
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=3600)
    t0 = time.perf_counter()
    c.request("POST", "/v1/chat/completions", body=body, headers={"Content-Type": "application/json"})
    r = c.getresponse()
    if r.status != 200:
        raise RuntimeError(f"HTTP {r.status}: {r.read()[:300]!r}")
    ttft, text = None, []
    while True:
        line = r.readline()
        if not line:
            break
        line = line.strip()
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if data == b"[DONE]":
            break
        ev = json.loads(data)
        for ch in ev.get("choices", []):
            piece = (ch.get("delta") or {}).get("content") or ""
            if piece:
                if ttft is None:
                    ttft = time.perf_counter() - t0
                text.append(piece)
    total = time.perf_counter() - t0
    c.close()
    return {"first_chunk_s": round(ttft if ttft is not None else total, 3), "total_s": round(total, 3),
            "text": "".join(text)}


class Server:
    """A `nexus-runtime serve` process on a free loopback port; always stopped on exit."""

    def __init__(self, models: Path, disk: Path | None):
        env = dict(os.environ)
        env.pop("NEXUS_PREFIX_DISK_DIR", None)
        if disk is not None:
            env["NEXUS_PREFIX_DISK_DIR"] = str(disk)
            env["NEXUS_PREFIX_DISK_MIN_TOKENS"] = "256"
        self.port = free_port()
        self.proc = subprocess.Popen([str(exe("nexus-runtime")), "serve", "--models-dir", str(models),
                                      "--host", "127.0.0.1", "--port", str(self.port)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)

    def __enter__(self):
        for _ in range(600):
            try:
                get(self.port, "/health")
                return self
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server did not start")

    def __exit__(self, *exc):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()

    def model(self) -> str:
        ids = [m["id"] for m in get(self.port, "/v1/models").get("data", [])]
        if not ids:
            raise RuntimeError("no model listed")
        return sorted(ids)[0]

    def counters(self) -> dict:
        ms = get(self.port, "/api/ps").get("models", [])
        return {m["name"]: (m.get("nexus_serving") or {}) for m in ms}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", required=True, type=Path)
    ap.add_argument("--prefix-words", type=int, default=1500)
    ap.add_argument("--max-tokens", type=int, default=24)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    if not 50 <= a.prefix_words <= 20000 or not 1 <= a.max_tokens <= 256:
        ap.error("--prefix-words 50..20000, --max-tokens 1..256")
    system = agent_template(a.prefix_words)
    q1 = [{"role": "system", "content": system}, {"role": "user", "content": "Which tool lists a folder? One line."}]
    q2 = [{"role": "system", "content": system}, {"role": "user", "content": "Which tool runs the tests? One line."}]
    hi = [{"role": "user", "content": "hi"}]
    models = Path(tempfile.mkdtemp(prefix="nxdb32-models-"))
    disk = Path(tempfile.mkdtemp(prefix="nxdb32-disk-")) / "prefix"
    out = {"model_file": a.model.name, "prefix_words": a.prefix_words, "max_tokens": a.max_tokens}
    try:
        link_in(a.model, models)
        with Server(models, disk) as s:
            name = s.model()
            out["warm_1"] = chat(s.port, name, hi, 1)
            out["A_cold"] = chat(s.port, name, q1, a.max_tokens)
            out["B_ram_hit"] = chat(s.port, name, q2, a.max_tokens)
            for _ in range(1200):
                pd = s.counters().get(name, {}).get("prefix_disk") or {}
                if pd.get("writes", 0) >= 1:
                    break
                time.sleep(0.1)
            out["counters_1"] = s.counters().get(name)
        files = sorted(disk.rglob("*.nxkv"))
        out["disk_files"] = [{"bytes": f.stat().st_size} for f in files]
        with Server(models, disk) as s:
            out["warm_2"] = chat(s.port, name, hi, 1)
            out["C_disk_hit_after_restart"] = chat(s.port, name, q1, a.max_tokens)
            out["D_after_restart"] = chat(s.port, name, q2, a.max_tokens)
            out["counters_2"] = s.counters().get(name)
        with Server(models, None) as s:
            out["warm_3"] = chat(s.port, name, hi, 1)
            out["E_cold_after_restart_no_disk"] = chat(s.port, name, q1, a.max_tokens)
    finally:
        shutil.rmtree(models, ignore_errors=True)
        shutil.rmtree(disk.parent, ignore_errors=True)
    out["same_text_A_C_E"] = out["A_cold"]["text"] == out["C_disk_hit_after_restart"]["text"] == \
        out["E_cold_after_restart_no_disk"]["text"]
    out["same_text_B_D"] = out["B_ram_hit"]["text"] == out["D_after_restart"]["text"]
    a.out.write_text(json.dumps(out, indent=2))
    pd = (out.get("counters_2") or {}).get("prefix_disk") or {}
    print(f"{a.model.name}: cold {out['A_cold']['first_chunk_s']} s, RAM hit {out['B_ram_hit']['first_chunk_s']} s, "
          f"after restart from disk {out['C_disk_hit_after_restart']['first_chunk_s']} s "
          f"(cold after restart {out['E_cold_after_restart_no_disk']['first_chunk_s']} s); disk hits {pd.get('hits')}, "
          f"tokens {pd.get('hit_tokens')}, rejected {pd.get('rejected')}; file bytes "
          f"{[f['bytes'] for f in out['disk_files']]}; same text A=C=E {out['same_text_A_C_E']}, "
          f"B=D {out['same_text_B_D']}")
    return 0 if out["same_text_A_C_E"] and out["same_text_B_D"] and pd.get("hits", 0) >= 1 else 1


if __name__ == "__main__":
    sys.exit(main())
