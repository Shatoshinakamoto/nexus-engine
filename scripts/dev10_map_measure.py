#!/usr/bin/env python3
"""
File: scripts/dev10_map_measure.py
Purpose: DEV-10 measurement (projects larger than the model's context): `nexus-develop work` with and without the
         project map (--map-chars) on a generated project of 40 modules (~80 KB, far more than one prompt holds).
         The goal needs one existing helper hidden in a neutrally named module (pkg/util_17.py fmt_amount); the check
         expects its exact money format. Reports pass rate, rounds, model calls and seconds per mode.
Usage:   python3 scripts/dev10_map_measure.py BINARY ENDPOINT MODEL [TRIALS] [MAP_CHARS]
Security: fresh temporary folders; the check is approved by digest as the window does and run by the loop without
          a shell. Standard library only.
"""
import hashlib, json, os, random, shutil, subprocess, sys, tempfile, time

binary, ep, model = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3]
TRIALS = int(sys.argv[4]) if len(sys.argv) > 4 else 3
MAP = sys.argv[5] if len(sys.argv) > 5 else "6000"
TOPICS = ["date", "path", "colour", "queue", "token", "matrix", "cache", "retry", "graph", "unit", "parser", "image"]
CHECK = '''from report import total_line
assert total_line([1000, 234.5]) == "Total: EUR 1.234,50", total_line([1000, 234.5])
assert total_line([0.1, 0.2]) == "Total: EUR 0,30", total_line([0.1, 0.2])
assert total_line([1234567]) == "Total: EUR 1.234.567,00", total_line([1234567])
print("ok")
'''
HELPER = '''

def fmt_amount(x):
    """Format a number as money text like 'EUR 1.234,50' (dot thousands, comma decimals, two places)."""
    s = f"{x:,.2f}"
    return "EUR " + s.replace(",", "_").replace(".", ",").replace("_", ".")
'''


def make_project(proj):
    rnd = random.Random(7)  # same project every trial
    os.makedirs(os.path.join(proj, "pkg"))
    open(os.path.join(proj, "pkg", "__init__.py"), "w").close()
    total = 0
    for m in range(40):
        topic = TOPICS[m % len(TOPICS)]
        parts = [f'"""Helpers for {topic} handling (module {m})."""\n']
        for k in range(8):
            name = f"{topic}_{rnd.choice(['load', 'save', 'scale', 'merge', 'split', 'check', 'count', 'pick'])}_{k}"
            parts.append(f'\n\ndef {name}(value, limit={k + 1}):\n    """{topic.title()} step {k}: returns value clipped to limit."""\n'
                         f'    if value > limit:\n        return limit\n    return value\n')
        if m == 17:
            parts.append(HELPER)
        text = "".join(parts)
        total += len(text)
        with open(os.path.join(proj, "pkg", f"util_{m:02d}.py"), "w") as f:
            f.write(text)
    with open(os.path.join(proj, "check.py"), "w") as f:
        f.write(CHECK)
    return total


def once(map_on):
    tmp = tempfile.mkdtemp(prefix="dev10-map-")
    data, proj = os.path.join(tmp, "data"), os.path.join(tmp, "proj")
    os.makedirs(data)
    size = make_project(proj)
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
                "Write report.py with total_line(values) so check.py passes. Reuse the project's existing helpers where one fits.",
                "--endpoint", ep, "--model", model, "--workers", "1", "--rounds", "2", "--warm"]
        if map_on:
            args += ["--map-chars", MAP]
        t0 = time.time()
        r = run(*args)
        rep = json.loads(r.stdout) if r.stdout.strip() else {}
        rp = os.path.join(proj, "report.py")
        code = open(rp).read() if os.path.exists(rp) else ""
        return {"map": map_on, "passed": bool(rep.get("passed")), "rounds": rep.get("rounds"), "model_calls": rep.get("modelCalls"),
                "seconds": round(time.time() - t0, 1), "project_bytes": size, "used_helper": "fmt_amount" in code,
                "exit": r.returncode, "log_tail": r.stderr[-600:], "report_py": code[:600]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


rows = []
for t in range(TRIALS):
    for m in (False, True):
        row = once(m)
        row["trial"] = t + 1
        rows.append(row)
        print(json.dumps(row), flush=True)
summary = {}
for m in (False, True):
    rs = [r for r in rows if r["map"] == m]
    summary["map" if m else "no_map"] = {"runs": len(rs), "passed": sum(r["passed"] for r in rs),
        "used_helper": sum(r["used_helper"] for r in rs), "mean_seconds": round(sum(r["seconds"] for r in rs) / len(rs), 1)}
print(json.dumps({"model": model, "map_chars": MAP, "summary": summary}, indent=1))
