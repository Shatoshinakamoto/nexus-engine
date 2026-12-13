#!/usr/bin/env python3
"""NTI-115 gate: does nexus-runtime stop generating when the client disconnects, and how fast is prefill?

Purpose
    Measures, against a running `nexus-runtime serve` on loopback:
      1. prefill speed (prompt tokens per second) for a few prompt sizes, using `max_tokens: 1` requests;
      2. for each request kind (streamed chat, plain chat, streamed chat with tools, plain chat with tools,
         plain /v1/completions, a decode-phase plain chat, and the Ollama /api/chat (stream and plain) and
         /api/generate routes), how long the runtime keeps burning CPU after the
         client closes its socket mid-request. The runtime's CPU time is read from /proc/<pid>/stat.
    Writes a JSON report and prints a table. Exit code 0 = every cell stopped within the limit.

Inputs / trust boundaries
    Talks only to a loopback URL given on the command line (refused otherwise, CWE-918). Reads /proc of the runtime
    process id given with --pid. Prompts are synthetic text made here; no user data, no secrets, no network.

Security
    - Loopback-only target check (SSRF guard, CWE-918).
    - No shell, no eval; stdlib only (http.client, json, socket).
    - The report holds timings and token counts only.

Dependencies: Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import socket
import sys
import time
import urllib.parse

CLK_TCK = os.sysconf("SC_CLK_TCK")


def cpu_seconds(pid: int) -> float:
    """Total user+system CPU seconds used so far by process `pid` (from /proc/<pid>/stat)."""
    with open(f"/proc/{pid}/stat", encoding="ascii") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    # fields[11] = utime, fields[12] = stime (0-based after the closing paren of comm).
    return (int(fields[11]) + int(fields[12])) / CLK_TCK


def filler(n_words: int, seed: int) -> str:
    """Deterministic filler text, unique per seed so no prefix cache can reuse an earlier prompt."""
    rng = random.Random(seed)
    vocab = ("river stone lamp orbit garden copper signal maple harbor quiet engine paper violet summit "
             "lantern cedar marble falcon prism thunder velvet meadow canyon ember").split()
    return f"[{seed}] " + " ".join(rng.choice(vocab) for _ in range(n_words))


TOOLS = [{
    "type": "function",
    "function": {
        "name": "lookup",
        "description": "Look up a word.",
        "parameters": {"type": "object", "properties": {"word": {"type": "string"}}, "required": ["word"]},
    },
}]


def body_for(kind: str, model: str, words: int, seed: int) -> tuple[str, dict]:
    """Request path and JSON body for one cell kind."""
    text = filler(words, seed)
    if kind == "completions":
        return "/v1/completions", {"model": model, "prompt": text + "\nSummary:", "max_tokens": 64, "temperature": 0}
    if kind == "decode-plain":
        msg = f"{filler(8, seed)}\nWrite the numbers from 1 to 400, one per line, with a word after each."
        return "/v1/chat/completions", {"model": model, "messages": [{"role": "user", "content": msg}],
                                        "max_tokens": 1500, "temperature": 0}
    if kind.startswith("ollama-"):
        # Ollama wire (/api/chat streams by default; /api/generate here is a plain one-shot request).
        opts = {"num_predict": 64, "temperature": 0}
        if kind == "ollama-generate":
            return "/api/generate", {"model": model, "prompt": text, "stream": False, "options": opts}
        return "/api/chat", {"model": model, "messages": [{"role": "user", "content": text}],
                             "stream": kind == "ollama-chat-stream", "options": opts}
    b = {"model": model, "messages": [{"role": "user", "content": text + "\nSummarise this in one line."}],
         "max_tokens": 64, "temperature": 0}
    if kind.startswith("tools"):
        b["tools"] = TOOLS
    if kind.endswith("stream"):
        b["stream"] = True
    return "/v1/chat/completions", b


def send_and_drop(host: str, port: int, path: str, body: dict, after_s: float) -> None:
    """Send a request on a raw socket, wait `after_s` seconds, then close it without reading the reply."""
    data = json.dumps(body).encode()
    s = socket.create_connection((host, port), timeout=10)
    s.sendall(
        f"POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode() + data)
    time.sleep(after_s)
    # Hard close (RST) so the server sees the disconnect at once, as a killed client would.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
    s.close()


def wait_idle(pid: int, limit_s: float, window: float = 0.5, idle_frac: float = 0.10) -> tuple[float, float]:
    """Seconds until the process uses < idle_frac of one core over `window`, and CPU-seconds burnt meanwhile."""
    t0 = time.monotonic()
    c0 = cpu_seconds(pid)
    while True:
        a = cpu_seconds(pid)
        time.sleep(window)
        b = cpu_seconds(pid)
        now = time.monotonic() - t0
        if (b - a) / window < idle_frac:
            return now - window, b - c0
        if now > limit_s:
            return float("inf"), b - c0


def post_json(host: str, port: int, path: str, body: dict, timeout: float) -> tuple[dict, float]:
    """POST and read a JSON reply; returns (reply, wall seconds)."""
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    t0 = time.monotonic()
    c.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
    r = c.getresponse()
    out = json.loads(r.read() or b"{}")
    return out, time.monotonic() - t0


def get_json(host: str, port: int, path: str) -> dict:
    c = http.client.HTTPConnection(host, port, timeout=30)
    c.request("GET", path)
    return json.loads(c.getresponse().read())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default="http://127.0.0.1:11500")
    ap.add_argument("--pid", type=int, required=True, help="nexus-runtime process id (for /proc CPU time)")
    ap.add_argument("--model", required=True)
    ap.add_argument("--prefill-words", default="150,600,1200", help="comma list of filler word counts")
    ap.add_argument("--cancel-words", type=int, default=1500, help="filler words for the disconnect cells")
    ap.add_argument("--drop-after", type=float, default=4.0, help="seconds before the client disconnects")
    ap.add_argument("--limit", type=float, default=10.0, help="max seconds of work after the disconnect")
    ap.add_argument("--kinds", default="stream,plain,tools-stream,tools-plain,completions,decode-plain,ollama-chat-stream,ollama-chat,ollama-generate")
    ap.add_argument("--report", required=True)
    a = ap.parse_args()

    u = urllib.parse.urlparse(a.url)
    # SECURITY: loopback only; this script must never send load at a remote host (CWE-918).
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1"):
        print("refused: --url must be http on loopback", file=sys.stderr)
        return 2
    host, port = u.hostname, u.port or 80
    seed = int(time.time())
    report: dict = {"model": a.model, "prefill": [], "cancel": [], "drop_after_s": a.drop_after, "limit_s": a.limit}

    # Warm the model so load time is not counted as prefill.
    post_json(host, port, "/v1/chat/completions",
              {"model": a.model, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1}, 600)

    for i, w in enumerate(int(x) for x in a.prefill_words.split(",")):
        _, body = body_for("plain", a.model, w, seed + 100 + i)
        body["max_tokens"] = 1
        out, secs = post_json(host, port, "/v1/chat/completions", body, 1200)
        pt = (out.get("usage") or {}).get("prompt_tokens", 0)
        row = {"words": w, "prompt_tokens": pt, "seconds": round(secs, 2),
               "prompt_tokens_per_s": round(pt / secs, 1) if secs else None}
        report["prefill"].append(row)
        print(f"prefill {pt:5d} tokens in {secs:6.1f} s = {row['prompt_tokens_per_s']} tok/s", flush=True)

    before = get_json(host, port, "/health").get("generations_stopped_on_disconnect")
    ok_all = True
    for j, kind in enumerate(k for k in a.kinds.split(",") if k):
        wait_idle(a.pid, 120)
        path, body = body_for(kind, a.model, a.cancel_words, seed + 200 + j)
        c0 = cpu_seconds(a.pid)
        send_and_drop(host, port, path, body, a.drop_after)
        busy_before = cpu_seconds(a.pid) - c0
        secs, cpu_after = wait_idle(a.pid, a.limit + 30)
        ok = secs <= a.limit
        ok_all &= ok
        row = {"kind": kind, "cpu_s_before_drop": round(busy_before, 1), "seconds_to_idle": round(secs, 2),
               "cpu_s_after_drop": round(cpu_after, 1), "pass": ok}
        report["cancel"].append(row)
        print(f"{kind:13s} busy {busy_before:5.1f} cpu-s before drop; idle {secs:6.2f} s after "
              f"({cpu_after:5.1f} cpu-s) {'PASS' if ok else 'FAIL'}", flush=True)

    after = get_json(host, port, "/health").get("generations_stopped_on_disconnect")
    report["stopped_counter"] = {"before": before, "after": after}
    # The runtime must still answer after all the drops.
    out, _ = post_json(host, port, "/v1/chat/completions",
                       {"model": a.model, "messages": [{"role": "user", "content": "hello there"}],
                        "max_tokens": 8, "temperature": 0}, 300)
    report["still_serving"] = bool(out.get("choices"))
    ok_all &= report["still_serving"]
    report["pass"] = ok_all
    with open(a.report, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"counter {before} -> {after}; still serving {report['still_serving']}; "
          f"{'PASS' if ok_all else 'FAIL'}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
