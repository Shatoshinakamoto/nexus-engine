#!/usr/bin/env python3 -I
"""tests/real/production/cap_trace.py -- risk-sampled trace of the 16,860 Fourth Mode capability entries (W5, plan 5.5).

Purpose: for a risk-sampled subset of the capability catalog (docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md)
decide, entry by entry, whether it can be traced (1) to code that exists, (2) to a test that references it, and (3) to a test
that PASSED in an archived run. Receipts from the shared domain check (`/v1/nexus/capabilities/execute`) are measured and
reported separately and are NEVER counted as execution of the specific capability.
Sample (seeded, reproducible): R1 every CAP-361..CAP-400 (the configurable safeguards); R2 every entry of the core and
extended tiers (id <= 1860) in the security-sensitive domains VI (zero-trust mesh), VIII (MCP capability security),
X (provenance, safeguards, unlearning) and XIV (developer API incl. /safeguards); R3 a seeded 10 percent of the deep-expansion
entries of those four domains; R4 a seeded 2 percent of everything else.
Inputs: argv[1] = nexus-runtime binary (for the live receipt comparison, optional), argv[2] = cargo test log of a full
workspace run (for the executed tier), argv[3] = output CSV path. Output: JSON summary line + CSV.
Trust boundary: reads repo files only (untrusted text is only matched, never executed); the server is loopback.
Dependencies: Python standard library.
"""
import csv, importlib.util, json, os, random, re, sys
_p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_harness.py")
_s = importlib.util.spec_from_file_location("_harness", _p); H = importlib.util.module_from_spec(_s); _s.loader.exec_module(H)

BIN = sys.argv[1] if len(sys.argv) > 1 else ""
TESTLOG = sys.argv[2] if len(sys.argv) > 2 else ""
OUT = sys.argv[3] if len(sys.argv) > 3 else "cap-trace.csv"
SEED = 20261128
REPO = os.getcwd()
CATALOG = "docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md"

# ---------------------------------------------------------------- parse the catalog
entries, sec = [], ""
cur = None
for line in open(os.path.join(REPO, CATALOG), encoding="utf-8"):
    line = line.rstrip("\n")
    if line.startswith("## "):
        sec = line[3:]
        cur = None
        continue
    m = re.match(r"^(\d+)\. \[(.)\] \*\*`CAP-(\d+)` — (.*?)\*\*:?\s*$", line)
    if m:
        cur = {"id": int(m.group(3)), "title": m.group(4), "section": sec, "body": ""}
        entries.append(cur)
    elif cur is not None and line.startswith("     "):
        cur["body"] += line.strip() + "\n"
assert len(entries) == 16860 and len({e["id"] for e in entries}) == 16860, "catalog parse changed"

ROMAN = {"I": 1, "II": 2, "III": 3, "IV": 4, "V": 5, "VI": 6, "VII": 7, "VIII": 8, "IX": 9, "X": 10, "XI": 11, "XII": 12, "XIII": 13, "XIV": 14}


def domain_of(e):
    m = re.match(r"Domain ([IVX]+|\d+)", e["section"])
    if not m:
        return 0
    t = m.group(1)
    return ROMAN.get(t) or int(t)


def tier_of(e):
    if e["id"] <= 600:
        return "core"
    if e["id"] <= 1860:
        return "extended"
    return "deep"


for e in entries:
    e["domain"], e["tier"] = domain_of(e), tier_of(e)
    e["generated"] = bool(re.search(r" #\d+ × ", e["title"]) or (e["tier"] == "deep" and " × " in e["title"]))

# ---------------------------------------------------------------- sample
rng = random.Random(SEED)
SENS = {6, 8, 10, 14}
sample, why = {}, {}


def add(e, reason):
    if e["id"] not in sample:
        sample[e["id"]] = e
        why[e["id"]] = reason


for e in entries:
    if 361 <= e["id"] <= 400:
        add(e, "R1 safeguards 361-400")
for e in entries:
    if e["domain"] in SENS and e["tier"] in ("core", "extended"):
        add(e, "R2 sensitive domain core/extended")
deep_sens = [e for e in entries if e["domain"] in SENS and e["tier"] == "deep"]
for e in rng.sample(deep_sens, k=len(deep_sens) // 10):
    add(e, "R3 sensitive domain deep 10%")
rest = [e for e in entries if e["id"] not in sample]
for e in rng.sample(rest, k=len(rest) // 50):
    add(e, "R4 other 2%")

# ---------------------------------------------------------------- index the code and the tests
SRC_DIRS = ["crates", "claude-ui/src", "claude-rust", "packages", "scripts", "tests"]
rs_code, rs_test, other_test = {}, {}, {}
defs = set()
route_strings = set()
for top in SRC_DIRS:
    for root, dirs, files in os.walk(os.path.join(REPO, top)):
        dirs[:] = [d for d in dirs if d not in ("node_modules", "target", "dist", ".git")]
        for f in files:
            path = os.path.join(root, f)
            rel = os.path.relpath(path, REPO)
            if f.endswith(".rs"):
                txt = open(path, encoding="utf-8", errors="replace").read()
                idx = txt.find("#[cfg(test)]")
                is_tests_dir = "/tests/" in rel or rel.startswith("tests/")
                code, test = (("", txt) if is_tests_dir else ((txt, "") if idx < 0 else (txt[:idx], txt[idx:])))
                rs_code[rel], rs_test[rel] = code, test
                for m in re.finditer(r"\b(?:fn|struct|enum|trait|const|static|type)\s+([A-Za-z_][A-Za-z0-9_]*)", code):
                    defs.add(m.group(1))
                for m in re.finditer(r'"((?:GET |POST )?/(?:v1|nexus|api)[^"\s]*)"', code):
                    route_strings.add(m.group(1).split(" ")[-1])
            elif f.endswith((".py", ".ts", ".js", ".mjs")) and ("test" in f.lower() or "/tests/" in rel):
                other_test[rel] = open(path, encoding="utf-8", errors="replace").read()

# passing Rust tests from the archived workspace run
passed = set()
if TESTLOG and os.path.exists(TESTLOG):
    for l in open(TESTLOG, encoding="utf-8", errors="replace"):
        m = re.match(r"^test (\S+) \.\.\. ok$", l.strip())
        if m:
            passed.add(m.group(1))
passed_short = {p.split("::")[-1] for p in passed}


def tokens(e):
    txt = e["title"] + "\n" + e["body"]
    syms, routes = set(), set()
    for b in re.findall(r"`([^`]+)`", txt):
        for r in re.findall(r"/(?:v1/nexus|nexus|v1|api)/[A-Za-z0-9_/\-:{}.]+", b):
            routes.add(r.rstrip("/").rstrip(":"))
        for s in re.findall(r"[A-Za-z_][A-Za-z0-9_]{5,}", b):
            if "_" in s or any(c.isupper() for c in s[1:]):
                syms.add(s)
    return syms, routes


def test_fn_names_with(text, needle):
    """Names of test functions in `text` whose body (until the next fn) contains `needle`."""
    names = []
    parts = re.split(r"\n\s*(?:async\s+)?fn\s+", text)
    for part in parts[1:]:
        name = re.match(r"([A-Za-z0-9_]+)", part)
        if name and needle in part:
            names.append(name.group(1))
    return names


rows = []
for cid in sorted(sample):
    e = sample[cid]
    syms, routes = tokens(e)
    code_hits = sorted(s for s in syms if s in defs)[:4]
    route_hits = sorted(r for r in routes if r in route_strings or any(r.startswith(x) for x in route_strings if len(x) > 12))[:3]
    needles = [f"CAP-{cid}"] + code_hits + route_hits
    id_in_code = any(f"CAP-{cid}`" in c or f"CAP-{cid})" in c or f"CAP-{cid}," in c or f"CAP-{cid} " in c or f"CAP-{cid}\n" in c for c in rs_code.values())
    test_names, test_files = [], set()
    for rel, t in rs_test.items():
        for n in needles:
            if n and n in t:
                names = test_fn_names_with(t, n)
                if names:
                    test_names += names
                    test_files.add(rel)
    py_hits = [rel for rel, t in other_test.items() if any(n in t for n in needles if n)]
    ex = sorted({n for n in test_names if n in passed_short})
    rust_tests = sorted(set(test_names))
    if ex:
        verdict = "executed-test-references-symbol-or-id"
    elif rust_tests:
        verdict = "test-referenced-not-in-passing-log"
    elif code_hits or route_hits or id_in_code:
        verdict = "code-only-no-test"
    else:
        verdict = "no-code-trace"
    rows.append({"cap": cid, "domain": e["domain"], "tier": e["tier"], "generated_template": int(e["generated"]), "sampled_by": why[cid],
                 "code_symbols": ";".join(code_hits), "routes": ";".join(route_hits), "id_in_code": int(id_in_code),
                 "rust_tests": ";".join(rust_tests[:3]), "passing_rust_tests": ";".join(ex[:3]), "other_tests": ";".join(py_hits[:2]),
                 "verdict": verdict, "title": e["title"][:110]})

with open(OUT, "w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)

from collections import Counter
by_verdict = Counter(r["verdict"] for r in rows)
by_sample = {k: Counter(r["verdict"] for r in rows if r["sampled_by"].startswith(k)) for k in ("R1", "R2", "R3", "R4")}
gen_all = sum(1 for e in entries if e["generated"])
H.check("RR-W5-600", len(rows) > 0, {"catalog entries": len(entries), "sampled": len(rows), "by rule": {k: sum(by_sample[k].values()) for k in by_sample}})
print(json.dumps({"verdict_counts": dict(by_verdict), "per_rule": {k: dict(v) for k, v in by_sample.items()},
                  "template_generated_in_catalog": gen_all, "template_in_sample": sum(r["generated_template"] for r in rows),
                  "ids_referenced_in_rust_source": len({m for c in rs_code.values() for m in re.findall(r"CAP-(\d+)", c)}),
                  "passing_rust_tests_in_log": len(passed)}))

# ---------------------------------------------------------------- live receipts: shared domain check
if BIN:
    with H.Server(BIN, 18756) as S:
        mism_domain, receipts, same = 0, {}, {}
        for r in rows:
            s, j = S.call("POST", "/v1/nexus/capabilities/execute", {"cap_id": r["cap"]})
            if s != 200:
                continue
            receipts[r["cap"]] = j
            if j.get("domain_index") != sample[r["cap"]]["domain"]:
                mism_domain += 1
        ok_all = all(j.get("verified") for j in receipts.values())
        H.check("RR-W5-601", len(receipts) == len(rows) and ok_all, {"every sampled id answers verified": ok_all, "receipts": len(receipts)})
        # The check behind a receipt is one fixed self-test per domain: two different capabilities of a domain differ only in
        # id and label text. Show it: caps 361 and 400 (both safeguards) vs the catalog's own titles.
        a, b = receipts.get(361), receipts.get(400)
        H.check("RR-W5-602", bool(a and b) and a["domain_index"] == b["domain_index"] and a["verified"] and b["verified"],
                {"361": (a or {}).get("subsystem"), "400": (b or {}).get("subsystem"), "titles": [sample[361]["title"][:70], sample[400]["title"][:70]]})
        # W5-F14 fix: the receipt and the checklist now say what they cover instead of claiming per-capability evidence.
        H.check("RR-W5-603a", all(j.get("status") == "DOMAIN_SELF_TEST_PASSED" and "not specific" in j.get("scope", "") for j in receipts.values()),
                {"receipts label themselves a domain self-test": sorted({j.get("status") for j in receipts.values()})})
        s, j = S.call("GET", "/v1/nexus/capabilities/checklist")
        # FM-V 2026-12-07: the count is now the ids with archived contract evidence (embedded evidence file),
        # never the whole catalog.
        ids = j.get("individually_verified_ids") or []
        H.check("RR-W5-603", "completion_percentage" not in j and isinstance(j.get("individually_verified"), int)
                and j.get("individually_verified") == len(ids) < j.get("total_capabilities", 0)
                and j.get("status") == "CATALOGED_SOME_CONTRACT_VERIFIED",
                {"checklist reports only evidenced ids": j.get("status"), "verified": j.get("individually_verified")})
        s, j = S.call("POST", "/v1/nexus/capabilities/execute", {"cap_id": 0})
        H.check("RR-W5-604", s in (400, 422), {"id 0 refused": s})
        s, j = S.call("POST", "/v1/nexus/capabilities/execute", {"cap_id": 16861})
        H.check("RR-W5-605", s in (400, 422), {"id 16861 refused": s})
H.finish("cap_trace")
