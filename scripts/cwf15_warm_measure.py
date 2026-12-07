#!/usr/bin/env python3
"""
File: scripts/cwf15_warm_measure.py
Purpose: CWF-15 measurement on the real work loop: `nexus-develop work` cold vs `--warm` (each worker resumes its
         previous KV on nexus-runtime) on a one-file task that small models usually fail on round 1, so later rounds
         happen. Reports per run: passed, rounds, model calls, seconds, seconds per model call, resumed tokens.
Usage:   python3 scripts/cwf15_warm_measure.py BINARY ENDPOINT MODEL [TRIALS]
Security: fresh temporary data and project folders; the check is approved by digest exactly as the window does;
          the loop itself runs it without a shell. Standard library only.
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, time

binary, ep, model = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3]
TRIALS = int(sys.argv[4]) if len(sys.argv) > 4 else 2
CHECK = '''from text import slugify
cases = [("Hello World", "hello-world"), ("  Trim me  ", "trim-me"), ("Many   spaces", "many-spaces"),
         ("Dots.and_underscores", "dots-and-underscores"), ("--Edge--case--", "edge-case"), ("C++ & Rust!", "c-rust"),
         ("Already-slug", "already-slug"), ("", "")]
bad = [(i, o, slugify(i)) for i, o in cases if slugify(i) != o]
for i, o, got in bad:
    print(f"slugify({i!r}) returned {got!r}, expected {o!r}")
raise SystemExit(1 if bad else 0)
'''


def once(warm):
    tmp = tempfile.mkdtemp(prefix="cwf15-warm-")
    data, proj = os.path.join(tmp, "data"), os.path.join(tmp, "proj")
    os.makedirs(data), os.makedirs(proj)
    run = lambda *a: subprocess.run([binary, f"--nexus-data-dir={data}", *a], capture_output=True, text=True, timeout=3600)
    try:
        with open(os.path.join(proj, "check.py"), "w") as f:
            f.write(CHECK)
        pj = json.loads(run("act", "projectCreate", json.dumps({"name": "Slug"})).stdout)["value"]["id"]
        ck = json.loads(run("act", "checkAdd", json.dumps({"projectId": pj, "name": "check", "argv": ["python3", "check.py"]})).stdout)["value"]["id"]
        bp = os.path.join(data, "develop", "board.json")
        board = json.load(open(bp))
        for c in board["checks"]:
            if c["id"] == ck:
                c["approvedDigest"] = hashlib.sha256(b"python3\x00check.py\x00\x01").hexdigest()
        json.dump(board, open(bp, "w"))
        args = ["work", "--project", pj, "--check", ck, "--root", proj, "--goal",
                "Write text.py with slugify(s) so check.py passes.", "--endpoint", ep, "--model", model,
                "--workers", "1", "--rounds", "3"] + (["--warm"] if warm else [])
        t0 = time.time()
        r = run(*args)
        secs = time.time() - t0
        rep = json.loads(r.stdout) if r.stdout.strip() else {}
        m = re.search(r"warm: (\d+) prompt tokens resumed", r.stderr)
        calls = rep.get("modelCalls", 0) or 1
        return {"warm": warm, "passed": bool(rep.get("passed")), "rounds": rep.get("rounds"), "model_calls": rep.get("modelCalls"),
                "seconds": round(secs, 1), "seconds_per_call": round(secs / calls, 1),
                "resumed_tokens": int(m.group(1)) if m else 0, "exit": r.returncode, "log_tail": r.stderr[-300:]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


rows = []
for t in range(TRIALS):
    for warm in (False, True):
        row = once(warm)
        row["trial"] = t + 1
        rows.append(row)
        print(json.dumps(row), flush=True)
summary = {}
for warm in (False, True):
    rs = [r for r in rows if r["warm"] == warm]
    calls = sum(r["model_calls"] or 0 for r in rs) or 1
    summary["warm" if warm else "cold"] = {"runs": len(rs), "passed": sum(r["passed"] for r in rs),
        "model_calls": calls, "seconds_per_call": round(sum(r["seconds"] for r in rs) / calls, 1),
        "resumed_tokens": sum(r["resumed_tokens"] for r in rs)}
print(json.dumps({"model": model, "summary": summary}, indent=1))
