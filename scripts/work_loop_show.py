"""
File: scripts/work_loop_show.py
Purpose: prints one `work_loop_e2e.py --real` result (report, step log, files) for the HistoryTest log.
Usage: python3 scripts/work_loop_show.py RESULT.json MODEL
Security: reads a local JSON file only; prints model-written file text as data.
"""
import json, sys
d = json.load(open(sys.argv[1])); c = d["checks"][1]; x = c["detail"]
print("MODEL", sys.argv[2], "passed=", c["ok"])
print(json.dumps(x["report"], indent=1)); print(x["log"])
for k, v in x["files"].items():
    print("--- file", k); print(v)
