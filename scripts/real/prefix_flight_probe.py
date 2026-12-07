"""scripts/real/prefix_flight_probe.py -- AR-20 measurement (arena-nexus-engine ch.53 patch A): cold duplicate prefix fills.

Purpose: decide whether a prefix flight / frontend prefix preparation (AR-20) is worth building. Starts
`nexus-runtime serve` (continuous batching, --max-sessions 8, prefix cache on) on one compiled model and sends N
requests that share one long system prompt and differ only in a short question (max_tokens 1). Two orders:
  cold  -- all N at once (every request misses before any publishes its prefix);
  warm  -- one request first, then the other N-1 at once (what a perfect prefix flight could reach).
Reports wall time to finish all, the mean finish time, and the engine's AR-20 counters from /api/ps
(cold_overlaps, duplicate_fills, duplicate_tokens, ready ms). A fresh server per order so the cache starts empty.
Usage: python3 -I scripts/real/prefix_flight_probe.py MODEL_DIR_OR_GGUF [N] [PREFIX_CHARS]  (env NEXUS_BIN_DIR: binaries)
Security: server bound to 127.0.0.1 on a free port; repo-built binaries; prompts are repo files (no user data);
scratch temp dir removed at exit; the server is always terminated. Counters only: prompts are never logged.
Attribution: idea from Arena (arena.ai) arena-nexus-engine chapter 53.
"""
import http.client
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# NEXUS_BIN_DIR overrides the binary folder (e.g. a shared CARGO_TARGET_DIR on another drive); a path, never executed as shell.
BIN = Path(os.environ.get("NEXUS_BIN_DIR") or ROOT / "target/release")
DOC = (ROOT / "docs/features/serving-runtime.md").read_text(encoding="utf-8")


def free_port() -> int:
    """Return a free loopback TCP port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(port: int, body: dict, timeout: float = 3600) -> dict:
    """POST one chat completion to the local server and return the parsed reply."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
    return json.loads(c.getresponse().read())


def stats(port: int) -> dict:
    """Read the prefix-cache counters from /api/ps (nexus_serving.prefix_cache)."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request("GET", "/api/ps")
    body = json.loads(c.getresponse().read())
    for m in body.get("models", []):
        pc = (m.get("nexus_serving") or {}).get("prefix_cache")
        if pc:
            return pc
    return {}


def run_order(models: Path, order: str, n: int, prefix: str) -> dict:
    """Start a fresh server, send the N requests in `order` (cold|warm), return timings and counters."""
    port = free_port()
    env = dict(os.environ, NEXUS_PREFIX_CACHE="16")
    srv = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", str(models), "--port", str(port),
                            "--max-sessions", "8"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    try:
        for _ in range(600):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c.request("GET", "/v1/models")
                if c.getresponse().status == 200:
                    break
            except OSError:
                time.sleep(0.5)
        # Load the model with an unrelated tiny prompt so load time is not measured.
        post(port, {"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1, "temperature": 0})
        done: dict[int, float] = {}

        def one(i: int, t0: float) -> None:
            post(port, {"model": "m", "max_tokens": 1, "temperature": 0, "messages": [
                {"role": "system", "content": prefix},
                {"role": "user", "content": f"Question {i}: name one word from the text."}]})
            done[i] = time.time() - t0

        t0 = time.time()
        first = []
        if order == "warm":
            one(0, t0)
            first = [0]
        threads = [threading.Thread(target=one, args=(i, t0)) for i in range(n) if i not in first]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        wall = time.time() - t0
        return {"order": order, "n": n, "wall_s": round(wall, 2),
                "finish_mean_s": round(statistics.mean(done.values()), 2),
                "finish_all_s": sorted(round(x, 2) for x in done.values()), "prefix_cache": stats(port)}
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=30)
        except subprocess.TimeoutExpired:
            srv.kill()


def main() -> None:
    mdir = Path(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    chars = int(sys.argv[3]) if len(sys.argv) > 3 else 3000
    # SECURITY: bounded inputs (CWE-400).
    if not 2 <= n <= 8 or not 200 <= chars <= 20000:
        sys.exit("N must be 2..8 and PREFIX_CHARS 200..20000")
    prefix = DOC[:chars]
    with tempfile.TemporaryDirectory(prefix="flight-") as d:
        models = Path(d) / "models"
        models.mkdir()
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(mdir), "--output", str(models / "m.nexus"),
                        "--policy", "f16"], check=True, capture_output=True, timeout=1800)
        for order in ("cold", "warm", "cold", "warm"):
            r = run_order(models, order, n, prefix)
            r["model"] = mdir.name
            r["prefix_chars"] = chars
            print(json.dumps(r), flush=True)


if __name__ == "__main__":
    main()
