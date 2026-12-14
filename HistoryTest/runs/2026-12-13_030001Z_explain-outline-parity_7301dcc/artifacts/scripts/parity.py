"""NTI-108 parity: marks of the library outline vs the NTI-53 prototype on the same diff (per handle)."""
import json, sys
def load(p):
    return {d["handle"]: d for d in json.load(open(p))}
ok = True
for c in sys.argv[1:]:
    a, b = load(f"{c}-proto.json"), load(f"{c}-lib.json")
    same_handles = set(a) == set(b)
    diff_marks = [h for h in a if h in b and a[h]["mark"] != b[h]["mark"]]
    diff_tests = [h for h in a if h in b and set(a[h]["tests"]) != set(b[h]["tests"])]
    counts = lambda d: {m: sum(1 for x in d.values() if x["mark"] == m) for m in ("checked", "reached", "assumed", "unexplained")}
    print(f"{c}: symbols proto {len(a)} lib {len(b)}; same handles {same_handles}; mark differences {len(diff_marks)}; "
          f"named-test differences {len(diff_tests)}; proto {counts(a)} lib {counts(b)}")
    for h in diff_marks[:5]: print("  mark", h, a[h]["mark"], b[h]["mark"])
    for h in diff_tests[:5]: print("  tests", h, a[h]["tests"], b[h]["tests"])
    ok &= same_handles and not diff_marks
print("PARITY", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
