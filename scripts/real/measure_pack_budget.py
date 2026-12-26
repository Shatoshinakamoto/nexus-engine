#!/usr/bin/env python3
"""CAP-425: what does NEXUS_PACK_AUTO_BUDGET=1 change for a real small model behind the proxy?

Usage: python3 -I scripts/real/measure_pack_budget.py <nexus-runtime> <nexus-proxy> <model.gguf>

Starts the runtime on loopback and the proxy twice in front of it (switch off, switch on), then asks
at temperature 0 about long chats:
  plain    6 short sums after about 900 words of chat (only the size of the prompt should matter);
  near     6 short questions about a code stated about 400 words back;
  far      6 questions about a code stated about 1,200 words back, worded as work over several files.
Prints right answers, prompt tokens and seconds per answer. Plain substring scoring.

SECURITY: loopback only; children get a minimal environment (CWE-526); the model and the proxy's
database live in a private temporary folder that is removed afterwards (CWE-377).
"""
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

RUNTIME, PROXY, MODEL = (os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3])
work = tempfile.mkdtemp(prefix="nexus-pack-")
shutil.copy(MODEL, os.path.join(work, "qwen.gguf"))
rng = random.Random(425)
NAMES = ["Harbor", "Juniper", "Falcon", "Meadow", "Copper", "Willow"]


def chat(before, after, fact, question):
    """`before` words of chat, the fact, `after` words of chat, then the question."""
    def filler(words):
        out = []
        for n in range(words // 40):
            out.append({"role": "user", "content": f"Note {n}. " + "The routine check went well today. " * 6})
            out.append({"role": "assistant", "content": "Understood."})
        return out
    stated = [{"role": "user", "content": fact}, {"role": "assistant", "content": "Noted."}] if fact else []
    return filler(before) + stated + filler(after) + [{"role": "user", "content": question}]


def cases():
    out = {"plain": [], "near": [], "far": []}
    for i, name in enumerate(NAMES):
        a, b = rng.randrange(11, 60), rng.randrange(11, 60)
        out["plain"].append((chat(900, 0, "", f"What is {a} + {b}? Answer with the number."), str(a + b)))
        code = str(rng.randrange(1000, 9999))
        fact = f"The door code of the {name} room is {code}."
        out["near"].append((chat(400, 400, fact, f"What is the door code of the {name} room? Answer with the number."), code))
        ask = (f"Before we refactor the codebase across src/a.rs, src/b.rs, src/c.rs and src/d.rs end to end, "
               f"what is the door code of the {name} room? Answer with the number.")
        out["far"].append((chat(200, 1200, fact, ask), code))
    return out


def wait(url):
    for _ in range(150):
        try:
            urllib.request.urlopen(url, timeout=2)
            return
        except OSError:
            time.sleep(0.2)
    raise SystemExit(f"no answer from {url}")


def ask(port, messages):
    body = json.dumps({"model": "qwen", "stream": False, "messages": messages,
                       "options": {"temperature": 0, "num_predict": 24}}).encode()
    start = time.time()
    r = urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/api/chat", body, {"Content-Type": "application/json"}), timeout=900)
    v = json.load(r)
    return v["message"]["content"], v.get("prompt_eval_count") or 0, time.time() - start


base_env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]}
quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "cwd": work}
runtime = subprocess.Popen([RUNTIME, "serve", "--models-dir", work, "--port", "18435"], env=base_env, **quiet)
CASES = cases()
try:
    wait("http://127.0.0.1:18435/api/version")
    for mode, port in (("off", 18436), ("on", 18437)):
        env = dict(base_env)
        if mode == "on":
            env["NEXUS_PACK_AUTO_BUDGET"] = "1"
        proxy = subprocess.Popen([PROXY, "--port", str(port), "--ollama-url", "http://127.0.0.1:18435",
                                  "--db-path", os.path.join(work, f"{mode}.db")], env=env, **quiet)
        try:
            wait(f"http://127.0.0.1:{port}/api/version")
            for kind, items in CASES.items():
                right, tokens, secs, last = 0, 0, 0.0, ""
                for messages, want in items:
                    last, n, s = ask(port, messages)
                    right += want in last
                    tokens += n
                    secs += s
                print(f"{mode} {kind}: {right}/{len(items)} right, {tokens // len(items)} prompt tokens, "
                      f"{secs / len(items):.1f} s per answer, last answer: {last[:100]!r}", flush=True)
        finally:
            proxy.terminate()
            proxy.wait()
finally:
    runtime.terminate()
    runtime.wait()
    shutil.rmtree(work, ignore_errors=True)
