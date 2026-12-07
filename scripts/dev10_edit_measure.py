#!/usr/bin/env python3
"""
File: scripts/dev10_edit_measure.py
Purpose: DEV-10 measurement (arena row "fix-after-prompt: failure localization, delta repair"): fix one function in
         a 40 KB module (400 functions) with `nexus-develop work`, default (long files shown as outline + relevant
         parts, changed with EDIT blocks) vs `--whole-files` (the whole file in the prompt, rewritten whole).
         The check tests the fixed function AND two untouched ones, so a cut or damaged rewrite fails.
Usage:   python3 scripts/dev10_edit_measure.py BINARY ENDPOINT MODEL [TRIALS]
Security: fresh temporary folders; check approved by digest and run without a shell. Standard library only.
"""
import hashlib, json, os, shutil, subprocess, sys, tempfile, time

binary, ep, model = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3]
TRIALS = int(sys.argv[4]) if len(sys.argv) > 4 else 2
CHECK = '''from big import tax_rate, filler_0, filler_399
assert filler_0(1) == 1 and filler_399(1) == 400, "the other functions must stay as they are"
assert tax_rate("north") == 0.25, f"tax_rate('north') returned {tax_rate('north')!r}, expected 0.25"
assert tax_rate("south") == 0.1, f"tax_rate('south') returned {tax_rate('south')!r}, expected 0.1"
print("ok")
'''


def big():
    parts = [f'def filler_{k}(x):\n    """Filler step {k}: adds {k}."""\n    return x + {k}\n\n\n' for k in range(400)]
    parts.insert(213, 'def tax_rate(region):\n    """Tax rate for a sales region."""\n    if region == "north":\n        return 0.2\n    return 0.1\n\n\n')
    return "".join(parts)


def once(whole):
    tmp = tempfile.mkdtemp(prefix="dev10-edit-")
    data, proj = os.path.join(tmp, "data"), os.path.join(tmp, "proj")
    os.makedirs(data), os.makedirs(proj)
    text = big()
    open(os.path.join(proj, "big.py"), "w").write(text)
    open(os.path.join(proj, "check.py"), "w").write(CHECK)
    run = lambda *a: subprocess.run([binary, f"--nexus-data-dir={data}", *a], capture_output=True, text=True, timeout=3600)
    try:
        pj = json.loads(run("act", "projectCreate", json.dumps({"name": "Big"})).stdout)["value"]["id"]
        ck = json.loads(run("act", "checkAdd", json.dumps({"projectId": pj, "name": "check", "argv": ["python3", "check.py"]})).stdout)["value"]["id"]
        bp = os.path.join(data, "develop", "board.json")
        board = json.load(open(bp))
        for c in board["checks"]:
            if c["id"] == ck:
                c["approvedDigest"] = hashlib.sha256(b"python3\x00check.py\x00\x01").hexdigest()
        json.dump(board, open(bp, "w"))
        args = ["work", "--project", pj, "--check", ck, "--root", proj, "--goal",
                "Fix tax_rate in big.py: the north region's rate must be 0.25. Change nothing else.",
                "--endpoint", ep, "--model", model, "--workers", "1", "--rounds", "2", "--warm"] + (["--whole-files"] if whole else [])
        t0 = time.time()
        r = run(*args)
        rep = json.loads(r.stdout) if r.stdout.strip() else {}
        after = open(os.path.join(proj, "big.py")).read()
        return {"mode": "whole-files" if whole else "edits", "passed": bool(rep.get("passed")), "rounds": rep.get("rounds"),
                "model_calls": rep.get("modelCalls"), "edits_applied": rep.get("editsApplied"), "checks_replayed": rep.get("checksReplayed"), "seconds": round(time.time() - t0, 1),
                "file_bytes_before": len(text), "file_bytes_after": len(after), "refused": (rep.get("refusedWrites") or [])[:3],
                "log_tail": r.stderr[-300:]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# Optional 5th argument: edits | whole | both (default both). Long whole-file trials can outlive a cloud machine,
# so modes may be run as separate processes and their JSON rows joined afterwards.
MODES = {"edits": (False,), "whole": (True,), "both": (True, False)}[sys.argv[5] if len(sys.argv) > 5 else "both"]
rows = []
for t in range(TRIALS):
    for whole in MODES:
        row = once(whole)
        row["trial"] = t + 1
        rows.append(row)
        print(json.dumps(row), flush=True)
summary = {}
for mode in ("whole-files", "edits"):
    rs = [r for r in rows if r["mode"] == mode]
    if not rs:
        continue
    summary[mode] = {"runs": len(rs), "passed": sum(r["passed"] for r in rs), "mean_seconds": round(sum(r["seconds"] for r in rs) / len(rs), 1),
                     "file_kept_size": sum(abs(r["file_bytes_after"] - r["file_bytes_before"]) < 200 for r in rs)}
print(json.dumps({"model": model, "summary": summary}, indent=1))
