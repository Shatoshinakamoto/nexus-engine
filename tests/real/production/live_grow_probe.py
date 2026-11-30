#!/usr/bin/env python3 -I
"""tests/real/production/live_grow_probe.py -- answer-accuracy probe for grown models via llama-server. TEST TOOLING.

Purpose: on machines that have only `llama-server` (no llama-perplexity, no llama-cpp-python), measure what growth did
to a model by asking fixed questions with known answers, greedy, and counting correct answers. It complements the
perplexity measurement of `live_grow_quality.py`. Each model gets its own llama-server process on 127.0.0.1, which is
stopped afterwards (only the process this script started is stopped).
Inputs: argv[1] = path to llama-server; `--model NAME=PATH` (repeatable); `--port` (default 18093); `--threads`;
        `--extra` extra server arguments (for example "--device none -ngl 0" for CPU only); `--timeout` seconds per
        model load (default 1800, large MoE files load slowly from disk).
Outputs: one JSON line per model: name, file, load seconds, per-question answers, correct count, tokens per second;
        exit 1 if a model fails to load.
Trust boundary: loopback only; the model files are local untrusted bytes parsed by llama.cpp; no shell (argument
        lists, CWE-78); no network beyond 127.0.0.1.
Dependencies: Python standard library only.
"""
import argparse
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.request

# (prompt, accepted answers). Simple, unambiguous, checkable.
QUESTIONS = [
    ("Question: What is 17 times 23?\nAnswer:", ["391"]),
    ("Question: What is the capital of France?\nAnswer:", ["paris"]),
    ("Question: How many legs does a spider have?\nAnswer:", ["8", "eight"]),
    ("Question: What is the chemical symbol for gold?\nAnswer:", ["au"]),
    ("Question: Which planet is known as the Red Planet?\nAnswer:", ["mars"]),
    ("Question: In Python, what does len([1, 2, 3]) return?\nAnswer:", ["3", "three"]),
    ("Question: What is the boiling point of water at sea level in degrees Celsius?\nAnswer:", ["100"]),
    ("Question: Who wrote the play Romeo and Juliet?\nAnswer:", ["shakespeare"]),
]


def post(port, body, timeout):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/completion", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def wait_ready(port, proc, timeout):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(2)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("server")
    ap.add_argument("--model", action="append", required=True)
    ap.add_argument("--port", type=int, default=18093)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--extra", default="")
    ap.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args()
    if not 1024 <= a.port <= 65535:
        print(json.dumps({"error": "port must be 1024..65535"}))
        return 2
    failed = 0
    for item in a.model:
        name, _, path = item.partition("=")
        rec = {"name": name, "file": os.path.basename(path)}
        args = [a.server, "-m", path, "--host", "127.0.0.1", "--port", str(a.port), "-c", "512", "-t", str(a.threads)]
        args += shlex.split(a.extra)
        t0 = time.time()
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not wait_ready(a.port, proc, a.timeout):
                rec["error"] = "llama-server did not become ready"
                failed += 1
                print(json.dumps(rec), flush=True)
                continue
            rec["load_seconds"] = round(time.time() - t0, 1)
            answers, correct, tps = [], 0, []
            for prompt, ok in QUESTIONS:
                r = post(a.port, {"prompt": prompt, "n_predict": 16, "temperature": 0, "top_k": 1, "seed": 0,
                                  "cache_prompt": False}, timeout=900)
                text = r.get("content", "")
                hit = any(x in text.lower() for x in ok)
                correct += int(hit)
                answers.append({"q": prompt.splitlines()[0][10:60], "a": text.strip()[:60], "ok": hit})
                t = r.get("timings", {}).get("predicted_per_second")
                if t:
                    tps.append(t)
            rec.update({"correct": correct, "of": len(QUESTIONS), "answers": answers,
                        "tokens_per_second": round(sum(tps) / len(tps), 2) if tps else None})
        except Exception as e:
            rec["error"] = type(e).__name__
            failed += 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
        print(json.dumps(rec), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
