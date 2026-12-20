"""Dry run of tool_loop_bench.py routing (no model): is the needed tool sent at 13/36/120 tools?"""
import importlib.util, os, sys
sys.argv = ["x"]
spec = importlib.util.spec_from_file_location("b", "tests/real/runtime/tool_loop_bench.py")
b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
ok = total = 0
for n in (13, 36, 120):
    for mode in ("lean", "recall"):
        r = b.Router(os.environ["NXDB_BIN"], mode, b.catalog(n))
        for t in b.TASKS:
            p = [x["function"]["name"] for x in r.pick(t["prompt"], [])]
            hit = t["tool"] is None or t["tool"] in p
            ok += hit; total += 1
            print(f"catalog={n} mode={mode} task={t['id']} sent={len(p)} needed_sent={hit}")
        r.close()
print(f"needed tool sent {ok}/{total}")
sys.exit(0 if ok == total else 1)
