#!/usr/bin/env python3
"""
File: scripts/coord_runner_real.py
Purpose: CWF-14 real-model check: a closed thread gets "your turn" from the person; `nexus-develop runner --once`
         runs its turn on a real local model; passes when its reply reaches the coordinator and it set its status to working.
Usage: python3 scripts/coord_runner_real.py BINARY ENDPOINT MODEL
Security: temporary data folder; model output applied only through the runner allow-list and crate::coord checks.
"""
import json, os, shutil, subprocess, sys, tempfile, time
binary, ep, model = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3]
CO, W = "th_00000000000000c0", "th_00000000000000d1"
data = tempfile.mkdtemp(prefix="nexus-runner-real-")
run = lambda *a: subprocess.run([binary, f"--nexus-data-dir={data}", *a], capture_output=True, text=True, timeout=900)
try:
    pj = json.loads(run("act", "projectCreate", json.dumps({"name": "Runner"})).stdout)["value"]["id"]
    run("coord", "act", "roleSet", json.dumps({"projectId": pj, "threadId": CO, "role": "coordinator", "title": "main"}))
    run("coord", "act", "roleSet", json.dumps({"projectId": pj, "threadId": W, "role": "worker", "title": "desktop check"}))
    # Start as waiting so a statusSet to working is a real change the model made.
    run("coord", "act", "statusSet", json.dumps({"projectId": pj, "threadId": W, "status": "waiting"}))
    run("coord", "act", "personSay", json.dumps({"projectId": pj, "to": W, "text": "Your turn on Owner PC. Tell the coordinator you are starting the desktop check, and set your status to working."}))
    t0 = time.time()
    r = run("runner", "--project", pj, "--threads", W, "--endpoint", ep, "--model", model, "--once", "--show-answer")
    cv = json.loads(run("coord", "show", "--json").stdout); cv = cv.get("coord", cv)
    to_co = [m["text"] for m in cv["messages"] if m["to"] == CO and m["from"] == W]
    st = [x.get("status") for x in cv["roles"] if x["threadId"] == W]
    replied = any(m["from"] == W and m["to"] != W for m in cv["messages"])
    ok = bool(to_co) and st == ["working"]
    from_w = [{"to": m["to"], "text": m["text"]} for m in cv["messages"] if m["from"] == W]
    print(json.dumps({"model": model, "from_thread": from_w, "seconds": round(time.time() - t0, 1), "runner_log": r.stderr.strip(), "to_coordinator": to_co, "status": st, "replied": replied, "addressed_coordinator": bool(to_co), "status_set": st == ["working"], "pass": ok}, indent=1))
    sys.exit(0 if ok else 1)
finally:
    shutil.rmtree(data, ignore_errors=True)
