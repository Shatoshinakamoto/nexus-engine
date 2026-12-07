"""AR-06 measure-before-build: does charging shared prefix pages to every request slow a batch when the KV budget binds?

Purpose: the batching scheduler charges each request for all its pages, while requests that share a system prompt
really share those pages through the prefix cache (over-count 6.5x measured by examples/ar06_ledger_probe.rs).
This probe starts `nexus-runtime serve` with batching and the prefix cache on, warms the shared prefix with one
request, then sends N requests at once that share it, and reports wall time, per-request finish times and the
scheduler counters. Run it with NEXUS_BATCH_KV_TOKENS tight (the over-count binds) and loose (the budget a unique
ledger would effectively give for the same real memory) to see the possible gain.

Usage: python3 scripts/real/ar06_budget_probe.py MODEL_DIR N KV_TOKENS
Security: server bound to 127.0.0.1 on a free port; repo-built binaries; prompts are repo files; argument list, no
shell (CWE-78); scratch temp dir removed at exit; the server is always terminated. N is capped at 16 (CWE-400).
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# NEXUS_BIN_DIR overrides the binary folder (e.g. a shared CARGO_TARGET_DIR on another drive); a path, never executed as shell.
BIN = Path(os.environ.get("NEXUS_BIN_DIR") or ROOT / "target/release")
SYSTEM = (ROOT / "docs/features/serving-runtime.md").read_text(encoding="utf-8")[:4000]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port: int, method: str, path: str, body=None, timeout: float = 1800):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request(method, path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
    r = c.getresponse()
    return r.status, r.read()


def ask(port: int, i: int) -> None:
    body = {"model": "m", "messages": [{"role": "system", "content": SYSTEM},
                                       {"role": "user", "content": f"Question {i}: summarise point {i} in one sentence."}],
            "max_tokens": int(os.environ.get("AR06_MAX_TOKENS", "32")), "temperature": 0}
    status, _ = call(port, "POST", "/v1/chat/completions", body)
    if status != 200:
        raise RuntimeError(f"request {i} failed with HTTP {status}")


def main() -> None:
    mdir = Path(sys.argv[1])
    n = max(1, min(16, int(sys.argv[2])))
    kv_tokens = str(int(sys.argv[3]))
    env = dict(os.environ, NEXUS_BATCHING="1", NEXUS_PREFIX_CACHE="8", NEXUS_BATCH_MAX_RUNNING=str(n),
               NEXUS_BATCH_KV_TOKENS=kv_tokens)
    with tempfile.TemporaryDirectory(prefix="ar06-") as d:
        models = Path(d) / "models"
        models.mkdir()
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(mdir), "--output", str(models / "m.nexus"),
                        "--policy", "f16"], check=True, capture_output=True, timeout=1800)
        port = free_port()
        srv = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", str(models), "--port", str(port),
                                "--max-sessions", "16"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(600):
                try:
                    if call(port, "GET", "/v1/models", timeout=2)[0] == 200:
                        break
                except OSError:
                    time.sleep(0.5)
            ask(port, 999)  # warm: puts the shared system prompt in the prefix cache
            done = {}
            t0 = time.time()

            def one(i: int) -> None:
                ask(port, i)
                done[i] = time.time() - t0

            threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            wall = time.time() - t0
            ps = json.loads(call(port, "GET", "/api/ps")[1] or b"{}")
            serving = ps.get("nexus_serving", {}) if isinstance(ps, dict) else {}
            print(json.dumps({
                "model": mdir.name, "n": n, "kv_tokens": int(kv_tokens), "wall_s": round(wall, 2),
                "finish_s": sorted(round(x, 2) for x in done.values()),
                "batching": serving.get("batching"), "prefix_cache": serving.get("prefix_cache"),
            }), flush=True)
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=30)
            except subprocess.TimeoutExpired:
                srv.kill()


if __name__ == "__main__":
    main()
