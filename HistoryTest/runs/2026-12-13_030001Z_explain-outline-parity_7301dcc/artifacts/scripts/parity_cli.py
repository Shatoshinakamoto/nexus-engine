"""NTI-108: marks of `nexus explain BASE..HEAD --json` (git objects) vs the NTI-53 prototype (checkout) per handle."""
import json, sys
ok = True
for c in sys.argv[1:]:
    a = {d["handle"]: d["mark"] for d in json.load(open(f"{c}-proto.json"))}
    b = {d["handle"]: d["mark"] for d in json.load(open(f"{c}-cli.json"))["symbols"]}
    diff = [h for h in a if a.get(h) != b.get(h)] + [h for h in b if h not in a]
    print(f"{c}: proto {len(a)} symbols, nexus explain {len(b)}; mark or handle differences {len(diff)}")
    ok &= not diff
print("PARITY", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
