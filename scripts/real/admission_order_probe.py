"""scripts/real/admission_order_probe.py -- R9 measurement: FIFO versus shortest-prompt-first admission.

Purpose: decide whether shortest-first admission (NEXUS_BATCH_ADMIT=shortest, arena 07-research-portfolio R9 /
NX-14) lowers short-request latency without hurting total throughput. Starts `nexus-runtime serve` with few
running slots (--max-sessions 2), sends LONG long-prompt requests and then SHORT short-prompt requests (fixed
arrival order, 50 ms apart), each max_tokens 8, and reports per-class mean / p95 / max finish time, the total wall
time and the number of refused requests. Run once per admission order (env NEXUS_BATCH_ADMIT), fresh server each.
Usage: python3 -I scripts/real/admission_order_probe.py MODEL_DIR_OR_GGUF [LONG] [SHORT] [LONG_CHARS]  (env NEXUS_BIN_DIR: binaries)
Security: server bound to 127.0.0.1 on a free port; repo-built binaries; prompts are repo files (no user data);
bounded arguments; scratch temp dir removed at exit; the server is always terminated.
Attribution: idea from Arena (arena.ai) arena-nexus-engine R9 / NX-14.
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
DOC = (ROOT / "docs/features/serving-runtime.md").read_text(encoding="utf-8")


def free_port() -> int:
    """Return a free loopback TCP port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(port: int, body: dict, timeout: float = 3600) -> int:
    """POST one chat completion; return the HTTP status."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
    r = c.getresponse()
    r.read()
    return r.status


def p95(xs: list) -> float:
    """Nearest-rank 95th percentile."""
    xs = sorted(xs)
    return xs[max(0, int(round(0.95 * len(xs) + 0.5)) - 1)]


def main() -> None:
    mdir = Path(sys.argv[1])
    n_long = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    n_short = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    chars = int(sys.argv[4]) if len(sys.argv) > 4 else 5000
    # SECURITY: bounded inputs (CWE-400).
    if not (1 <= n_long <= 8 and 1 <= n_short <= 16 and 500 <= chars <= 20000):
        sys.exit("LONG 1..8, SHORT 1..16, LONG_CHARS 500..20000")
    with tempfile.TemporaryDirectory(prefix="admit-") as d:
        models = Path(d) / "models"
        models.mkdir()
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(mdir), "--output", str(models / "m.nexus"),
                        "--policy", "f16"], check=True, capture_output=True, timeout=1800)
        port = free_port()
        srv = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", str(models), "--port", str(port),
                                "--max-sessions", "2"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(600):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c.request("GET", "/v1/models")
                    if c.getresponse().status == 200:
                        break
                except OSError:
                    time.sleep(0.5)
            post(port, {"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1})
            res: dict = {}

            def one(kind: str, i: int, text: str, t0: float) -> None:
                st = post(port, {"model": "m", "max_tokens": 8, "temperature": 0,
                                 "messages": [{"role": "user", "content": text}]})
                res[(kind, i)] = (time.time() - t0, st)

            t0 = time.time()
            threads = []
            jobs = [("long", i, f"Long {i}: summarise.\n" + DOC[i * 700: i * 700 + chars]) for i in range(n_long)]
            jobs += [("short", i, f"Short {i}: say hello in one word.") for i in range(n_short)]
            for kind, i, text in jobs:
                t = threading.Thread(target=one, args=(kind, i, text, t0))
                t.start()
                threads.append(t)
                time.sleep(0.05)  # fixed arrival order
            for t in threads:
                t.join()
            wall = time.time() - t0
            out = {"model": mdir.name, "admit": os.environ.get("NEXUS_BATCH_ADMIT", "default (shortest)"), "wall_s": round(wall, 2),
                   "refused": sum(1 for v in res.values() if v[1] != 200)}
            for kind in ("short", "long"):
                xs = [v[0] for k, v in res.items() if k[0] == kind]
                out[kind] = {"n": len(xs), "mean_s": round(sum(xs) / len(xs), 2), "p95_s": round(p95(xs), 2),
                             "max_s": round(max(xs), 2)}
            print(json.dumps(out), flush=True)
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=30)
            except subprocess.TimeoutExpired:
                srv.kill()


if __name__ == "__main__":
    main()
