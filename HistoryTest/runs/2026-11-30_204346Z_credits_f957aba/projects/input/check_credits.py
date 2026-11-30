"""Checks the credits/citation files of nexus-engine (run from repo root).
Usage: python3 -I check_credits.py <cff-schema.json> <upstream-llama-LICENSE>
Exits 1 on any failure. Reads only local files."""
import json, re, sys, os, hashlib
import yaml, jsonschema
fails = 0
def check(ok, msg):
    global fails
    print(("PASS " if ok else "FAIL ") + msg)
    if not ok: fails += 1
schema = json.load(open(sys.argv[1]))
cff = yaml.safe_load(open("CITATION.cff"))
try:
    jsonschema.validate(cff, schema); check(True, "CITATION.cff valid against CFF 1.2.0 schema")
except jsonschema.ValidationError as e:
    check(False, f"CITATION.cff schema: {e.message}")
bib = open("docs/references/references.bib").read()
keys = re.findall(r"@\w+\{([^,]+),", bib)
check(len(keys) == len(set(keys)) and len(keys) > 0, f"references.bib {len(keys)} entries, keys unique")
check(bib.count("{") == bib.count("}"), "references.bib braces balanced")
for f in ["CREDITS.md", "docs/files/credits-and-citations.md", "third_party/README.md", "README.md", "docs/README.md"]:
    base = os.path.dirname(f)
    for link in re.findall(r"\]\(([^)]+)\)", open(f).read()):
        if link.startswith(("http", "#", "mailto")): continue
        p = os.path.normpath(os.path.join(base, link.split("#")[0]))
        if not os.path.exists(p): check(False, f"{f}: broken link {link}")
check(True, "local links checked (failures listed above, if any)")
a = hashlib.sha256(open("third_party/licenses/llama.cpp-ggml-MIT.txt","rb").read()).hexdigest()
b = hashlib.sha256(open(sys.argv[2],"rb").read()).hexdigest()
check(a == b, f"third_party llama.cpp licence identical to upstream (sha256 {a[:16]})")
for f in ["crates/nexus-ollama/src/quant.rs","crates/nexus-ollama/src/ggml_ternary_bridge.rs","crates/nexus-detect/src/gguf.rs","crates/nexus-runtime/src/cogentic.rs","crates/nexus-runtime/src/sandbox_windows.rs","crates/nexus-runtime/src/sandboxed_converter.rs","crates/nexus-runtime/src/isolation.rs"]:
    check("Attribution:" in open(f).read(), f"attribution header in {f}")
check("ggml authors" in open("NOTICE").read(), "NOTICE carries the ggml MIT copyright line")
print(f"{fails} failed"); sys.exit(1 if fails else 0)
