#!/usr/bin/env python3
"""CAP-415 / CAP-437: what does context folding (NEXUS_CONTEXT_FOLD_WORDS=1500) do on a real small model?

Usage: python3 -I scripts/real/measure_context_fold.py <nexus-runtime binary> <model.gguf>

Starts the runtime on loopback with the switch off and on and asks over /api/chat at temperature 0:
  doc-fits   8 questions about one code in a ~3,000-word document that the model's window holds;
  doc-big    8 such questions about a ~30,000-word document that it does not hold;
  chat-tag   4 long chats whose early turn states a code on a line starting "FACT:";
  chat-free  4 long chats that state it in an ordinary sentence.
Prints right answers, prompt tokens, seconds per answer and errors. Plain substring scoring.

SECURITY: loopback only; the child gets a minimal environment (CWE-526); the model is copied into a
private temporary folder that is removed afterwards (CWE-377). All text is generated here.
"""
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

BIN, MODEL = os.path.abspath(sys.argv[1]), sys.argv[2]
work = tempfile.mkdtemp(prefix="nexus-fold-")
shutil.copy(MODEL, os.path.join(work, "qwen.gguf"))
rng = random.Random(415437)
NAMES = ["Harbor", "Juniper", "Falcon", "Meadow", "Copper", "Willow", "Granite", "Lantern"]
NOTES = [
    "The weekly report for shelf {n} was filed without remarks.",
    "Crew {n} finished the routine check and went home on time.",
    "Delivery {n} arrived in the morning and was stored as usual.",
    "Meeting {n} was short and nothing was decided there.",
]


def notes(words):
    out, count, n = [], 0, 0
    while count < words:
        line = rng.choice(NOTES).format(n=n)
        out.append(line)
        count += len(line.split())
        n += 1
    return out


def document(words, i):
    """A document with eight similar code lines; the question is about number i."""
    codes = [str(rng.randrange(1000, 9999)) for _ in NAMES]
    lines = notes(words)
    for name, code in zip(NAMES, codes):
        lines.insert(rng.randrange(len(lines)), f"The door code of the {name} room is {code}.")
    text = "\n".join(lines) + f"\n\nWhat is the door code of the {NAMES[i]} room? Answer with the number."
    return [{"role": "user", "content": text}], codes[i]


def chat(i, tagged):
    code = str(rng.randrange(1000, 9999))
    fact = f"FACT: the door code of the {NAMES[i]} room is {code}." if tagged else f"By the way, the door code of the {NAMES[i]} room is {code}."
    messages = [{"role": "user", "content": fact}, {"role": "assistant", "content": "Noted."}]
    for _ in range(8):
        messages.append({"role": "user", "content": " ".join(notes(200))})
        messages.append({"role": "assistant", "content": "Understood."})
    messages.append({"role": "user", "content": f"What is the door code of the {NAMES[i]} room? Answer with the number."})
    return messages, code


CASES = {
    "doc-fits": [document(3000, i) for i in range(8)],
    "doc-big": [document(30000, i) for i in range(8)],
    "chat-tag": [chat(i, True) for i in range(4)],
    "chat-free": [chat(i, False) for i in range(4)],
}


def ask(port, messages):
    body = json.dumps({"model": "qwen", "stream": False, "messages": messages,
                       "options": {"temperature": 0, "num_predict": 24}}).encode()
    start = time.time()
    try:
        r = urllib.request.urlopen(urllib.request.Request(
            f"http://127.0.0.1:{port}/api/chat", body, {"Content-Type": "application/json"}), timeout=900)
        v = json.load(r)
    except urllib.error.HTTPError as e:
        return "HTTP %d: %s" % (e.code, e.read()[:200].decode(errors="replace")), None, time.time() - start
    return v["message"]["content"], v.get("prompt_eval_count"), time.time() - start


for mode, port in (("off", 18433), ("on", 18434)):
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]}
    if mode == "on":
        env["NEXUS_CONTEXT_FOLD_WORDS"] = "1500"
    p = subprocess.Popen([BIN, "serve", "--models-dir", work, "--port", str(port)], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/version", timeout=2)
                break
            except OSError:
                time.sleep(0.2)
        for kind, cases in CASES.items():
            right, tokens, secs, sample = 0, [], [], ""
            for messages, want in cases:
                answer, n, s = ask(port, messages)
                right += want in answer
                secs.append(s)
                if n:
                    tokens.append(n)
                sample = answer.replace("\n", " ")[:120]
            print(f"{mode} {kind}: {right}/{len(cases)} right, prompt tokens "
                  f"{round(sum(tokens) / len(tokens)) if tokens else 'none'}, "
                  f"{sum(secs) / len(secs):.1f} s per answer, last answer: {sample}", flush=True)
    finally:
        p.terminate()
        p.wait()
shutil.rmtree(work, ignore_errors=True)
