#!/usr/bin/env python3
"""
File: scripts/cwf15_feedback_measure.py
Purpose: CWF-15 measurement (nexus-engine docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md, DEV-10 MPI part). Compares
         three ways to give a worker model its failed check, on a one-file task that small models usually get
         wrong the first time:
           A  rounds  - today's work loop: a fresh call per round (the runtime's prefix cache may still reuse the prompt)
           B  inject  - stream the answer; when the FILE block closes, run the check at once and inject the failure
                        into the RUNNING answer (MPI "now" turn, POST /v1/nexus/sessions/{id}/inject)
           C  linger  - like A, but each round resumes the previous round's KV (MPX-10 nexus_linger_secs/nexus_resume)
         Reports per trial: passed, model calls, check runs, wall seconds, prompt tokens prefilled, answer tokens.
Usage:   python3 scripts/cwf15_feedback_measure.py ENDPOINT MODEL [TRIALS]   (ENDPOINT = nexus-runtime base URL)
Security: talks only to the given local endpoint (loopback expected); model output is written only to a fresh
          temporary folder as text.py and run by a fixed check (python3 -I check.py, no shell, 20 s timeout).
          Standard library only.
"""
import json, os, re, subprocess, sys, tempfile, time, urllib.request

EP, MODEL = sys.argv[1].rstrip("/"), sys.argv[2]
TRIALS = int(sys.argv[3]) if len(sys.argv) > 3 else 3
MAX_ROUNDS = 3

CHECK = '''from text import slugify
cases = [("Hello World", "hello-world"), ("  Trim me  ", "trim-me"), ("Many   spaces", "many-spaces"),
         ("Dots.and_underscores", "dots-and-underscores"), ("--Edge--case--", "edge-case"), ("C++ & Rust!", "c-rust"),
         ("Already-slug", "already-slug"), ("", "")]
bad = [(i, o, slugify(i)) for i, o in cases if slugify(i) != o]
for i, o, got in bad:
    print(f"slugify({i!r}) returned {got!r}, expected {o!r}")
raise SystemExit(1 if bad else 0)
'''
SYSTEM = ("You are a careful Python developer. Answer with exactly one file in this format:\n"
          "FILE: text.py\n```python\n<the whole file>\n```\n"
          "check.py is read-only and decides if you are done.")
GOAL = "Write text.py with a function slugify(s) that turns a title into a URL slug.\n\ncheck.py (read-only):\n```python\n" + CHECK + "```"
BLOCK = re.compile(r"FILE:\s*text\.py\s*\n```[a-z]*\n(.*?)\n```", re.S)


def post(path, body, stream=False):
    req = urllib.request.Request(EP + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    return urllib.request.urlopen(req, timeout=900)


def check(code, work):
    with open(os.path.join(work, "text.py"), "w") as f:
        f.write(code)
    r = subprocess.run([sys.executable, "-I", "check.py"], cwd=work, capture_output=True, text=True, timeout=20)
    return r.returncode == 0, (r.stdout + r.stderr)[-1500:]


def feedback(out):
    return "check.py failed:\n" + out + "\nWrite the corrected whole file in the same FILE format."


def chat(messages, extra=None):
    body = {"model": MODEL, "stream": False, "messages": messages, "options": {"temperature": 0, "num_predict": 700}}
    body.update(extra or {})
    with post("/api/chat", body) as r:
        return json.loads(r.read())


def run_rounds(work, linger):
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": GOAL}]
    st = {"calls": 0, "checks": 0, "prompt_tokens": 0, "answer_tokens": 0, "resumed_tokens": 0, "passed": False}
    resume = None
    for _ in range(MAX_ROUNDS):
        extra = {"nexus_linger_secs": 120} if linger else {}
        if linger and resume:
            extra["nexus_resume"] = resume
        a = chat(msgs, extra)
        st["calls"] += 1
        st["prompt_tokens"] += a.get("prompt_eval_count", 0)
        st["answer_tokens"] += a.get("eval_count", 0)
        st["resumed_tokens"] += a.get("nexus_resumed_tokens", 0) or 0
        resume = (a.get("nexus_linger") or {}).get("id")
        text = a.get("message", {}).get("content", "")
        m = BLOCK.search(text)
        if not m:
            msgs += [{"role": "assistant", "content": text}, {"role": "user", "content": "No FILE: text.py block found. " + feedback("")}]
            continue
        ok, out = check(m.group(1), work)
        st["checks"] += 1
        if ok:
            st["passed"] = True
            break
        # A: fresh context per round, as the work loop does: goal + last file + failure.
        # C: the same messages, but the KV of the previous turn is resumed.
        msgs += [{"role": "assistant", "content": text}, {"role": "user", "content": feedback(out)}]
    return st


def run_inject(work):
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": GOAL}]
    st = {"calls": 1, "checks": 0, "prompt_tokens": 0, "answer_tokens": 0, "injected": 0, "inject_refused": 0,
          "passed": False, "fallback_rounds": 0}
    body = {"model": MODEL, "stream": True, "nexus_inject": True, "messages": msgs,
            "options": {"temperature": 0, "num_predict": 1400}}
    text, seen, sess, last = "", 0, None, {}
    with post("/api/chat", body) as r:
        for line in r:
            if not line.strip():
                continue
            fr = json.loads(line)
            sess = sess or fr.get("nexus_session")
            text += fr.get("message", {}).get("content", "")
            last = fr
            blocks = BLOCK.findall(text)
            if len(blocks) > seen and st["checks"] < MAX_ROUNDS and not st["passed"]:
                seen = len(blocks)
                ok, out = check(blocks[-1], work)
                st["checks"] += 1
                if ok:
                    st["passed"] = True
                    continue  # let the answer end by itself
                try:
                    with post(f"/v1/nexus/sessions/{sess}/inject", {"content": feedback(out)}) as ir:
                        st["injected"] += 1 if ir.status in (200, 202) else 0
                except Exception:
                    st["inject_refused"] += 1  # the answer had already ended
    st["prompt_tokens"] += last.get("prompt_eval_count", 0)
    st["answer_tokens"] += last.get("eval_count", 0)
    if not st["passed"] and st["inject_refused"]:
        # The injection came too late: finish with ordinary rounds so the trial still ends with a verdict.
        rest = run_rounds(work, False)
        for k in ("calls", "checks", "prompt_tokens", "answer_tokens"):
            st[k] += rest[k]
        st["passed"], st["fallback_rounds"] = rest["passed"], rest["calls"]
    return st


def main():
    rows = []
    for trial in range(TRIALS):
        for mode in ("A-rounds", "B-inject", "C-linger"):
            work = tempfile.mkdtemp(prefix="cwf15-")
            with open(os.path.join(work, "check.py"), "w") as f:
                f.write(CHECK)
            t0 = time.time()
            st = run_inject(work) if mode == "B-inject" else run_rounds(work, mode == "C-linger")
            st.update({"mode": mode, "trial": trial + 1, "seconds": round(time.time() - t0, 1)})
            rows.append(st)
            print(json.dumps(st), flush=True)
    summary = {}
    for mode in ("A-rounds", "B-inject", "C-linger"):
        rs = [r for r in rows if r["mode"] == mode]
        summary[mode] = {"passed": sum(r["passed"] for r in rs), "trials": len(rs),
                         "mean_seconds": round(sum(r["seconds"] for r in rs) / len(rs), 1),
                         "mean_calls": round(sum(r["calls"] for r in rs) / len(rs), 2),
                         "mean_prompt_tokens": round(sum(r["prompt_tokens"] for r in rs) / len(rs), 1)}
    print(json.dumps({"model": MODEL, "summary": summary}, indent=1))


if __name__ == "__main__":
    main()
