#!/usr/bin/env python3
"""CAP-422: how much sooner does an answer arrive when the draft was sent to /v1/nexus/typing first?

Usage: python3 -I scripts/real/measure_typing.py <nexus-runtime binary> <model.gguf>

Starts the runtime on loopback with NEXUS_TYPING_ROOT on a temporary folder. For 6 questions that each
mention their own file, it times /api/chat at temperature 0 twice: sent cold, and sent after the same
text went to the typing route. Both get different files of the same shape, so neither reuses the other's
prompt cache. Prints seconds, prompt tokens and whether the answer holds the planted word.

SECURITY: loopback only; the child gets a minimal environment (CWE-526); the model is copied into a
private temporary folder that is removed afterwards (CWE-377).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

BIN, MODEL = os.path.abspath(sys.argv[1]), sys.argv[2]
PORT = 18433
work = tempfile.mkdtemp(prefix="nexus-typing-")
models, root = os.path.join(work, "models"), os.path.join(work, "project")
os.makedirs(models)
os.makedirs(root)
shutil.copy(MODEL, os.path.join(models, "qwen.gguf"))  # a copy: the runtime refuses linked model files
words = ["amber", "cobalt", "olive", "crimson", "silver", "violet", "indigo", "maroon", "teal", "ochre", "coral", "slate"]
for n, word in enumerate(words):
    lines = [f"Record {n}-{i}: station {i * 7 % 23} reported normal pressure and no faults." for i in range(60)]
    lines.insert(30, f"The door code word for site {n} is {word}.")
    with open(os.path.join(root, f"log{n}.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def post(path, text):
    body = json.dumps({"model": "qwen", "stream": False, "messages": [{"role": "user", "content": text}],
                       "options": {"temperature": 0, "num_predict": 16}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", body, {"Content-Type": "application/json"})
    start = time.monotonic()
    out = json.load(urllib.request.urlopen(req, timeout=600))
    return out, time.monotonic() - start


env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "NEXUS_TYPING_ROOT": root, "NEXUS_NUM_CTX": "4096"}
p = subprocess.Popen([BIN, "serve", "--models-dir", models, "--port", str(PORT)], env=env,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
rows = {"cold": [], "after typing": []}
try:
    for _ in range(150):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/version", timeout=2)
            break
        except Exception:
            time.sleep(0.2)
    post("/api/chat", "hello")  # loads the model outside the timed runs
    for n in range(12):
        text = f"What is the door code word for site {n}? @log{n}.txt"
        mode, warm = ("cold", 0.0) if n % 2 == 0 else ("after typing", None)
        if warm is None:
            _, warm = post("/v1/nexus/typing", text)
        out, seconds = post("/api/chat", text)
        answer = out["message"]["content"]
        rows[mode].append((seconds, out.get("prompt_eval_count"), words[n] in answer.lower(), warm))
        print(mode, n, f"{seconds:.2f}s", out.get("prompt_eval_count"), "tokens", f"warm {warm:.2f}s",
              "->", answer.replace("\n", " ")[:60])
finally:
    p.terminate()
    p.wait()
    shutil.rmtree(work, ignore_errors=True)
for mode, r in rows.items():
    print(f"{mode}: {sum(x[0] for x in r) / len(r):.2f}s per answer, {sum(x[2] for x in r)}/{len(r)} right, "
          f"{sum(x[1] for x in r) / len(r):.0f} prompt tokens")
