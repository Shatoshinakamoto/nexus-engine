"""Single PC pass, LRN-PC-2: precision/recall of `nexus-catdb lessons similar` on 300 real error texts.

Inputs: errors.jsonl (redacted error lines from logs on A:). Output: pc2r-report.json. Labels come from the rules in
label(), written by hand before any similarity result was seen: an environmental cause when one is named, else the
failing test, else the kind of message. SECURITY: argv lists only (CWE-78); error text is treated as data.
"""
import json, random, re, subprocess, sys, collections
D = r"A:\nexus-tests\lrn\pc2"; EXE = r"A:\nexus-tests\pcpass-e79c9bb\bin-7f2411c55\nexus-catdb.exe"; DB = D + r"\pc2r.catdb"
ENV = [("models-not-set", r"NEXUS_REAL_MODELS is not set|is not set: fetch"), ("no-sandbox", r"cannot enforce it|sandbox unavailable"),
       ("disk-space", r"kept free|not enough space|No space left"), ("paging-file", r"paging file|code: 1455"), ("linker", r"linking with"),
       ("permission", r"EACCES|[Pp]ermission denied|Access is denied|code: 5,"), ("file-in-use", r"being used by another process|code: 32,"),
       ("missing-module", r"No module named|cannot find module or crate|unresolved import"), ("missing-file", r"cannot find the file|No such file|code: 2,|not found in \[")]
def label(t):
    for n, p in ENV:
        if re.search(p, t): return "env:" + n
    m = re.search(r"thread '([^']+)'.*panicked at (\S+?):\d+", t)
    if m: return "test:" + (m[1] if m[1] != "<unnamed>" else m[2])
    for n, p in [("test-failed", r"^error: test failed, to rerun"), ("targets-failed", r"^error: \d+ targets? failed"), ("no-compile", r"^error: could not compile"),
                 ("missing-entry", r"AssertionError: Missing .* entrypoint"), ("sec-header", r"missing security standard"), ("weights", r"compile_weights.*failed"),
                 ("refused-update", r"update refused|trained update refused"), ("limits-file", r"growth limits file"), ("npm", r"^npm error (location|path|workspace)")]:
        if re.search(p, t): return "kind:" + n
    m = re.match(r"error\[(E\d+)\]", t)
    if m: return "rustc:" + m[1]
    return "kind:" + re.sub(r"'[^']*'|`[^`]*`|\S*[\\/]\S+|\d+", "_", t.split("\n")[0])[:60]
def run(args, text):
    p = subprocess.run([EXE, "--db", DB, "lessons", *args, "--file", "-"], input=text.encode(), capture_output=True, timeout=60)
    if p.returncode: raise RuntimeError(p.stderr.decode()[:200])
    return json.loads(p.stdout)
rows = [json.loads(l) for l in open(D + r"\errors.jsonl", encoding="utf-8-sig")]
random.Random(18).shuffle(rows); rows = rows[:300]
by_sig = {}; mixed = set()
for r in rows:
    r["label"] = label(r["text"]); r["sig"] = run(["fail", "--tool", r["tool"]], r["text"])["signature"]
    by_sig.setdefault(r["sig"], collections.Counter())[r["label"]] += 1
lab = {s: c.most_common(1)[0][0] for s, c in by_sig.items()}
tool = {r["sig"]: r["tool"] for r in rows}; text = {r["sig"]: r["text"] for r in rows}
pairs = {}
for s in lab:
    for h in run(["similar", "--tool", tool[s], "--k", "20"], text[s]):
        l = h.get("lesson", h); pairs[(s, l["signature"])] = (h["how"], h["similarity"])
same = {(a, b) for a in lab for b in lab if a != b and tool[a] == tool[b] and lab[a] == lab[b]}
def score(f):
    g = [p for p, v in pairs.items() if f(v)]; ok = sum(p in same for p in g)
    q = {a for a, _ in same}; hit = {a for a, b in g if (a, b) in same}
    return dict(hints=len(g), precision=round(ok / len(g), 3) if g else None, pair_recall=round(ok / len(same), 3), queries_with_a_match=len(q), query_recall=round(len(hit) / len(q), 3))
_m = [c for c in by_sig.values() if len(c) > 1]
rep = dict(errors_in_mixed_shapes=sum(sum(c.values()) for c in _m), largest_mixed=max(((sum(c.values()), len(c)) for c in _m), default=None), mixed=[dict(c) for c in _m], errors=len(rows), lessons=len(lab), labels=len(set(lab.values())), exact_merged=len(rows) - len(lab),
           exact_shape_mixing_labels=sum(len(c) > 1 for c in by_sig.values()), current=score(lambda v: True), one_slot_only=score(lambda v: v[0] == "one_slot"),
           jaccard_05=score(lambda v: v[0] == "jaccard"), jaccard_06=score(lambda v: v[0] == "jaccard" and v[1] >= .6), jaccard_07=score(lambda v: v[0] == "jaccard" and v[1] >= .7),
           wrong=[dict(how=v[0], sim=round(v[1], 2), a=lab[a], b=lab[b]) for (a, b), v in list(pairs.items()) if (a, b) not in same][:15])
json.dump(rep, open(D + r"\pc2r-report.json", "w"), indent=1); json.dump(rows, open(D + r"\labelled-r.json", "w"), indent=0); print(json.dumps(rep, indent=1))

