"""scripts/real/prefill_burst_probe.py -- AR-18 measurement: decode stalls while several long prompts prefill.

Purpose: decide whether a global per-tick prefill budget (AR-18) helps. Starts `nexus-runtime serve` with the
continuous-batching scheduler (--max-sessions 8) on one compiled model, streams one chat answer (A), and after A has
produced 16 tokens sends N long prompts at once (each max_tokens 1). The server's stream coalesces tokens into few chunks, so the
measures are: A's total time with and without the burst (slowdown), the longest gap between A's chunks, and the
burst requests' time to finish (mean and max). Run it with and without
NEXUS_BATCH_PREFILL_BUDGET to compare.
Usage: python3 -I scripts/real/prefill_burst_probe.py MODEL_DIR [N_BURST]
Security: server bound to 127.0.0.1 on a free port; repo-built binaries; prompts are repo files; scratch temp dir
removed at exit; the server is always terminated.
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
BIN = ROOT / "target/release"
LONG = (ROOT / "docs/features/serving-runtime.md").read_text(encoding="utf-8")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(port: int, body: dict, timeout: float = 1800):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
    return c, c.getresponse()


def main() -> None:
    mdir = Path(sys.argv[1])
    n_burst = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    with tempfile.TemporaryDirectory(prefix="burst-") as d:
        models = Path(d) / "models"
        models.mkdir()
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(mdir), "--output", str(models / "m.nexus"),
                        "--policy", "f16"], check=True, capture_output=True, timeout=1800)
        port = free_port()
        srv = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", str(models), "--port", str(port),
                                "--max-sessions", "8"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(600):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c.request("GET", "/v1/models")
                    if c.getresponse().status == 200:
                        break
                except OSError:
                    time.sleep(0.5)
            stamps = []
            burst_t0 = [None]
            done = []

            def burst(i: int) -> None:
                t0 = time.time()
                # Different prefixes so the prefix cache cannot share the prompts.
                text = f"Request {i}: summarise in one word.\n" + LONG[i * 200: i * 200 + 4500]
                c, r = post(port, {"model": "m", "messages": [{"role": "user", "content": text}],
                                   "max_tokens": 1, "temperature": 0})
                r.read()
                done.append(time.time() - t0)

            a_body = {"model": "m", "messages": [{"role": "user", "content": "Write a long story about a lighthouse keeper."}],
                      "max_tokens": 128, "temperature": 0, "stream": True, "stop": []}
            # Reference: A alone.
            t0 = time.time()
            c, r = post(port, a_body)
            r.read()
            a_alone = time.time() - t0
            t0 = time.time()
            c, r = post(port, a_body)
            threads = []
            for raw in r:
                line = raw.decode("utf-8", "replace").strip()
                if not line.startswith("data:"):
                    continue
                stamps.append(time.time())
                if len(stamps) == 1:
                    burst_t0[0] = time.time()
                    threads = [threading.Thread(target=burst, args=(i,)) for i in range(n_burst)]
                    for t in threads:
                        t.start()
            a_burst = time.time() - t0
            for t in threads:
                t.join()
            gaps = sorted(b - a for a, b in zip(stamps, stamps[1:]))
            print(json.dumps({
                "model": mdir.name, "budget": os.environ.get("NEXUS_BATCH_PREFILL_BUDGET", "none"), "burst": n_burst,
                "a_alone_s": round(a_alone, 2), "a_with_burst_s": round(a_burst, 2),
                "a_slowdown": round(a_burst / max(a_alone, 1e-9), 2), "a_chunks": len(stamps),
                "a_gap_max_s": round(gaps[-1], 2) if gaps else None,
                "burst_finish_mean_s": round(statistics.mean(done), 2), "burst_finish_max_s": round(max(done), 2),
                "burst_finish_all_s": sorted(round(x, 2) for x in done),
            }), flush=True)
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=30)
            except subprocess.TimeoutExpired:
                srv.kill()


if __name__ == "__main__":
    main()
