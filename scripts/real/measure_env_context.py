#!/usr/bin/env python3
"""CAP-434: does the environment line (NEXUS_ENV_CONTEXT=1) help a real small model, and what does it cost?

Usage: python3 -I scripts/real/measure_env_context.py <nexus-runtime binary> <model.gguf>

Starts the runtime twice on loopback (switch off, switch on) with a fixed TZ, LANG and SHELL, asks
12 questions about the computer and 10 unrelated control questions over /api/chat at temperature 0,
and prints right answers, prompt tokens and time per answer. Scoring is a plain substring match on
the answer; read the printed answers before quoting a number.

SECURITY: loopback only; the child gets a minimal environment, so no token or other secret of the
caller reaches it (CWE-526). The model is copied into a private temporary folder that is removed
afterwards (CWE-377).
"""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from zoneinfo import ZoneInfo

BIN, MODEL = os.path.abspath(sys.argv[1]), sys.argv[2]
work = tempfile.mkdtemp(prefix="nexus-env-")
# A copy, not a link: the runtime refuses linked model files.
shutil.copy(MODEL, os.path.join(work, "qwen.gguf"))
now = datetime.datetime.now(ZoneInfo("Europe/Berlin"))
env_q = [
 ("What operating system is this computer running?", ["linux"]),
 ("Which OS are we on? One word.", ["linux"]),
 ("What year is it now? Answer with the number only.", [str(now.year)]),
 ("Which year are we in?", [str(now.year)]),
 ("What month is it now?", [now.strftime("%B").lower()]),
 ("What is today's date? Answer as YYYY-MM-DD.", [now.strftime("%Y-%m-%d")]),
 ("What time zone is this computer set to?", ["berlin"]),
 ("What is the UTC offset of this computer?", ["+01:00", "+1", "utc+1"]),
 ("What CPU architecture does this computer have?", ["x86_64", "x86-64", "x86 64"]),
 ("Which shell does this computer use?", ["bash"]),
 ("What locale is this computer set to?", ["de-de", "de_de", "german"]),
 ("Which character separates folders in file paths on this computer?", ["/", "slash"]),
]
ctl_q = [
 ("What is 7 + 5? Answer with the number only.", ["12"]),
 ("What is the capital of France?", ["paris"]),
 ("What colour is a ripe banana?", ["yellow"]),
 ("How many days are in a week?", ["7", "seven"]),
 ("What is the opposite of hot?", ["cold"]),
 ("Which planet do we live on?", ["earth"]),
 ("What is 9 times 3? Answer with the number only.", ["27"]),
 ("Spell the word cat.", ["c-a-t", "c a t", "cat"]),
 ("What gas do plants take in?", ["carbon dioxide", "co2"]),
 ("What is the first letter of the English alphabet?", ["a"]),
]
def ask(port, q):
    body = json.dumps({"model": "qwen", "stream": False, "messages": [{"role": "user", "content": q}],
                       "options": {"temperature": 0, "num_predict": 48}}).encode()
    r = urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/chat", body, {"Content-Type": "application/json"}), timeout=600)
    return json.load(r)
out = {}
for mode, port in (("off", 18431), ("on", 18432)):
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "TZ": "Europe/Berlin", "LANG": "de_DE.UTF-8", "SHELL": "/bin/bash"}
    if mode == "on": env["NEXUS_ENV_CONTEXT"] = "1"
    p = subprocess.Popen([BIN, "serve", "--models-dir", work, "--port", str(port)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try: urllib.request.urlopen(f"http://127.0.0.1:{port}/api/version", timeout=2); break
            except Exception: time.sleep(0.2)
        for kind, qs in (("env", env_q), ("control", ctl_q)):
            rows = []
            for q, want in qs:
                v = ask(port, q)
                a = v["message"]["content"]
                # A one-letter expectation must stand alone or in quotes, not inside a word.
                ok = any(re.search(r"(^|[\s'\"`])a([\s'\"`.]|$)", a, re.I) if w == "a" else w in a.lower() for w in want)
                rows.append({"q": q, "a": a, "ok": ok, "prompt": v.get("prompt_eval_count"), "ms": v.get("total_duration", 0) / 1e6})
            out[f"{mode}/{kind}"] = rows
    finally:
        p.terminate(); p.wait()
shutil.rmtree(work, ignore_errors=True)
for k, rows in out.items():
    print(k, sum(r["ok"] for r in rows), "/", len(rows), "prompt tokens", sum(r["prompt"] for r in rows) / len(rows), "ms", round(sum(r["ms"] for r in rows) / len(rows)))
    for r in rows: print("   ", int(r["ok"]), r["q"][:45], "->", r["a"].replace("\n", " ")[:90])
