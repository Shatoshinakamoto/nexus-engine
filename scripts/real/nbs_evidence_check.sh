#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_evidence_check.sh
# Purpose: gate for the first half of NBS-48 (evidence lines for records kept outside nexus-bench, asked for by
#          nexus-database row NXDB-73) with the real nexus-bench binary: `nexus-bench evidence` prints one
#          `nexus-bench-evidence-v1` line per verified result, `nexus-bench evidence-check` is the reference
#          reader. The shared vectors in crates/nexus-bench/tests/data/evidence-vectors.json must come out of the
#          built binary byte for byte, and fresh records signed with throwaway keys must give lines whose every
#          field is worked out here independently (hashes with Python's hashlib, the model id with nexus-share).
# Security: CWE-347 (a changed, unsigned or foreign file gives no line), CWE-636 (all or nothing: one refused
#          input means nothing is printed), CWE-345 (the model hash is printed only for the record's own model;
#          another file is refused), CWE-59 (a link given as the model is refused), CWE-400 (file count, line
#          count and line length limits), CWE-117 / CWE-150 (a file name with a terminal escape is printed
#          escaped), CWE-20 (every refused line of the vectors is refused by the reader with the stated code; an
#          option the command does not take stops it).
#          Everything lives in a mktemp folder that is removed at the end; keys are throwaway. No network, no GPU.
# Inputs: NEXUS_BENCH_BIN and NEXUS_SHARE_BIN (optional, built binaries; built here when unset).
# Output: PASS line, exit 0; anything else is a failure.
# Dependencies: bash, cargo, python3 (standard library, run with -I).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -z "${NEXUS_BENCH_BIN:-}" ]; then cargo build -q -p nexus-bench; fi
if [ -z "${NEXUS_SHARE_BIN:-}" ]; then cargo build -q -p nexus-share; fi
B="$(realpath "${NEXUS_BENCH_BIN:-${CARGO_TARGET_DIR:-target}/debug/nexus-bench}")"
S="$(realpath "${NEXUS_SHARE_BIN:-${CARGO_TARGET_DIR:-target}/debug/nexus-share}")"
V="$(realpath crates/nexus-bench/tests/data)/evidence-vectors.json"
W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$B" "$S" "$W" "$V" <<'PY'
import base64, calendar, hashlib, json, os, subprocess, sys, time
b, share, w, vector = sys.argv[1:5]
FORMAT = "nexus-bench-evidence-v1"

def run(*args, code=0):
    """Runs the binary; returns (stdout, stderr) and insists on the exit code."""
    p = subprocess.run([b, *args], capture_output=True)
    assert p.returncode == code, (args, p.returncode, p.stdout[:400], p.stderr[:400])
    return p.stdout.decode(), p.stderr.decode()

def refused(code_word, *args):
    """The call must fail with exactly this fixed code and print NO line (all or nothing)."""
    out, err = run(*args, code=1)
    assert out == "", (args, out[:200])
    assert err.startswith(f"error: {code_word}"), (args, err)
    return err

def raw_cid(data):
    """CIDv1, raw codec, sha2-256, base32 lower case without padding: the id of one block of bytes."""
    body = bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(data).digest()
    return "b" + base64.b32encode(body).decode().lower().rstrip("=")

def write(name, data):
    path = f"{w}/{name}"
    open(path, "wb").write(data if isinstance(data, bytes) else data.encode())
    return path

# --- 1. The shared vectors come out of the built binary byte for byte ----------------------------------------
vec = json.load(open(vector))
assert vec["format"] == "nexus-bench-evidence-vectors-v1" and vec["line_format"] == FORMAT
assert vec["max_line_bytes"] == 4096
os.mkdir(f"{w}/vec")
good = []
for i, c in enumerate(vec["cases"]):
    rec = write(f"vec/{i:02}-{c['name']}.json", c["record"])
    args = ["evidence", rec]
    if c["model_file_text"] is not None:
        args += ["--model-file", write(f"model-{i}.txt", c["model_file_text"])]
    out, err = run(*args)
    assert out == c["line"] + "\n" and err == "", (c["name"], out, err)
    assert len(c["line"].encode()) <= 4096
    good.append(c["line"])
assert len(good) == 5
# Several records in one call: one line each, in the order given; a folder stands for its files in name order.
no_model = [f"{w}/vec/{i:02}-{c['name']}.json" for i, c in enumerate(vec["cases"]) if c["model_file_text"] is None]
want = "".join(c["line"] + "\n" for c in vec["cases"] if c["model_file_text"] is None)
assert run("evidence", *no_model)[0] == want
assert run("evidence", *reversed(no_model))[0] == "".join(reversed(want.splitlines(keepends=True)))
os.mkdir(f"{w}/folder")
for p in no_model:
    os.link(p, f"{w}/folder/{os.path.basename(p)}")
assert run("evidence", f"{w}/folder")[0] == want

# --- 2. The reference reader: every good line passes, every refused line is refused with its code ------------
lines_file = write("lines.jsonl", "\n".join(good) + "\n")
assert json.loads(run("evidence-check", lines_file)[0]) == {
    "ok": True, "format": FORMAT, "lines": 5, "with_model_sha256": 1}
# Blank lines and Windows line endings are not part of a line; an unknown field is ignored.
extra = vec["line_with_an_unknown_field"]["line"]
assert json.loads(run("evidence-check", write("crlf.jsonl", "\r\n\r\n" + "\r\n".join(good + [extra]) + "\r\n\r\n"))[0])["lines"] == 6
seen = set()
for c in vec["refused_lines"]:
    out, err = run("evidence-check", write("bad.jsonl", good[0] + "\n" + c["line"] + "\n"), code=1)
    assert out == "" and err == f"error: {c['error']} (line 2)\n", (c["name"], out, err)
    seen.add(c["error"])
assert seen == {"bad_evidence_entry", "bad_evidence_format", "bad_evidence_line", "evidence_line_too_long",
                "unknown_evidence_kind"}, seen
refused("no_evidence_lines", "evidence-check", write("empty.jsonl", "\n\n"))
# 100,000 lines are read; one more is refused.
shortest = min(good, key=len)
many = write("many.jsonl", (shortest + "\n") * 100_000)
assert json.loads(run("evidence-check", many)[0])["lines"] == 100_000
open(many, "a").write(shortest + "\n")
refused("too_many_lines", "evidence-check", many)
os.remove(many)

# --- 3. Fresh records: every field worked out here, not taken from the binary --------------------------------
def result(name, key_dir, model, right=37, items=120, bench="gsm8k", version="1", hw="cpu-avx2-32g",
           at="2026-12-22T09:30:15Z", pq=False, sign=True, seed=1):
    r = {"format": "nexus-bench-result-v1", "model_cid": model, "model_name": "gate model", "benchmark": bench,
         "benchmark_version": version, "data_sha256": "c" * 64, "config": {"shots": 0, "chain_of_thought": True,
         "tools": False, "thinking": "off", "temperature_milli": 0, "seed": seed, "harness": "gate",
         "harness_version": "1"}, "n_items": items, "hardware": hw, "created_at": at,
         "value_micro": right * 1000000 // items, "item_scores_micro": [1000000 * (i < right) for i in range(items)]}
    src = write(f"{name}.src", json.dumps(r))
    if not sign:
        return src, None
    out = f"{w}/{name}.json"
    extra = ["--pq"] if pq else []
    signed = json.loads(run("sign-result", src, "--key-dir", f"{w}/{key_dir}", "--out", out, *extra)[0])
    return out, signed["key"]

A = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
r1, k1 = result("r1", "k1", A)
line = json.loads(run("evidence", r1)[0])
data = open(r1, "rb").read()
secs = calendar.timegm(time.strptime("2026-12-22T09:30:15Z", "%Y-%m-%dT%H:%M:%SZ"))
# The settings hash as the format page states it: SHA-256 over the canonical JSON (sorted keys, no spaces) of the
# benchmark, its version, the item data hash and the run settings, under a fixed format word.
settings = {"format": "nexus-bench-settings-v1", "benchmark": "gsm8k", "benchmark_version": "1",
            "data_sha256": "c" * 64, "config": {"shots": 0, "chain_of_thought": True, "tools": False,
            "thinking": "off", "temperature_milli": 0, "seed": 1, "harness": "gate", "harness_version": "1"}}
settings_hash = hashlib.sha256(json.dumps(settings, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert line == {
    "format": FORMAT, "kind": "result",
    "record_sha256": hashlib.sha256(data).hexdigest(), "record_id": raw_cid(data), "signer": k1,
    "model_cid": A, "benchmark": "gsm8k", "value_micro": 308333, "direction": "higher", "items": 120,
    "hardware_class": "cpu-avx2-32g", "time_ms": secs * 1000, "benchmark_version": "1",
    "settings_sha256": settings_hash}, line
assert "model_sha256" not in line
# The same settings from another signer give the same settings hash; another seed does not.
r2, k2 = result("r2", "k2", A, right=90)
r3, _ = result("r3", "k1", A, seed=2)
assert k2 != k1
assert json.loads(run("evidence", r2)[0])["settings_sha256"] == line["settings_sha256"]
assert json.loads(run("evidence", r3)[0])["settings_sha256"] != line["settings_sha256"]
# An error metric is marked "lower".
r4, _ = result("r4", "k1", A, bench="librispeech-clean-wer", right=6, items=100)
assert json.loads(run("evidence", r4)[0])["direction"] == "lower"

# --- 4. The model file: bound only to the record's own model -------------------------------------------------
big = os.urandom(700_000)                          # more than one chunk: its id is a tree id, not a raw id
model = write("model.gguf", big)
cid = json.loads(subprocess.run([share, "cid", model], capture_output=True, check=True).stdout)["cid"]
assert cid != raw_cid(big) and cid.startswith("bafy")
rm, _ = result("rm", "k1", cid)
bound = json.loads(run("evidence", rm, "--model-file", model)[0])
assert bound["model_cid"] == cid and bound["model_sha256"] == hashlib.sha256(big).hexdigest()
assert "model_sha256" not in json.loads(run("evidence", rm)[0])
# Another file, even one byte different, is refused; so is a record of another model in the same call.
other = write("other.gguf", big[:-1] + bytes([big[-1] ^ 1]))
refused("model_mismatch", "evidence", rm, "--model-file", other)
refused("model_mismatch", "evidence", rm, r1, "--model-file", model)
# A link, a folder and a missing file are not hashed.
os.symlink(model, f"{w}/link.gguf")
refused("not_a_file", "evidence", rm, "--model-file", f"{w}/link.gguf")
refused("not_a_file", "evidence", rm, "--model-file", f"{w}/folder")
refused("unreadable", "evidence", rm, "--model-file", f"{w}/missing.gguf")

# --- 5. What does not verify gets no line, and one bad input stops the whole call ----------------------------
signed = data.decode()
assert '"value_micro":308333' in signed
changed = write("changed.json", signed.replace('"value_micro":308333', '"value_micro":990000'))
err = refused("", "evidence", r1, changed, r2)
assert "changed.json" in err and "r1.json" not in err, err
# A change the shape checks can't see (one letter of the model's name) fails at the signature.
assert '"model_name":"gate model"' in signed
refused("bad_signature", "evidence", write("renamed.json", signed.replace('"model_name":"gate model"', '"model_name":"gate m0del"')))
loose, _ = result("loose", "k1", A, sign=False)             # readable JSON, but not the one canonical spelling
refused("not_canonical", "evidence", loose)
no_sig = json.loads(signed)
del no_sig["sig"]
refused("unsigned", "evidence", write("unsigned.json", json.dumps(no_sig, sort_keys=True, separators=(",", ":"))))
refused("bad_json", "evidence", write("note.json", "not a record"))
# Records come first: a refused record stops the call before the model file is even opened, so a model of many
# gigabytes is never read for nothing.
refused("bad_json", "evidence", rm, f"{w}/note.json", "--model-file", f"{w}/missing.gguf")
refused("unknown_benchmark", "evidence", result("nobench", "k1", A, bench="no-such-bench")[0])
refused("other_version", "evidence", result("oldver", "k1", A, version="0")[0])
refused("bad_time", "evidence", result("feb30", "k1", A, at="2026-02-30T00:00:00Z")[0])
# A host card is a signed record of another kind: no line.
card = f"{w}/card.json"
run("host", "sign", r1, "--key-dir", f"{w}/k1", "--out", card, "--now", "2026-12-22T12:00:00Z")
refused("bad_json", "evidence", card)
# A published (imported) number is a signed record of another kind too: it was not measured by its signer.
imp = write("import.src", json.dumps({
    "format": "nexus-bench-import-v1", "model_id": "gate/model", "model_cid": A, "source_benchmark": "GSM8K",
    "benchmark": "gsm8k", "benchmark_version": "unstated", "value_micro": 990000,
    "source": {"url": "https://example.org/card", "publisher": "Gate vendor", "title": "Gate card",
               "published": "2026-12-01", "retrieved_at": "2026-12-21T09:00:00Z", "sha256": "cd" * 32,
               "locator": "Table 1", "licence": "quote-with-citation"},
    "tier": "I2", "created_at": "2026-12-21T09:00:00Z"}))
run("sign-import", imp, "--key-dir", f"{w}/k1", "--out", f"{w}/import.json")
assert '"ok": true' in run("verify", f"{w}/import.json")[0]          # a valid record of its own kind
refused("bad_json", "evidence", f"{w}/import.json")
refused("bad_json", "evidence", r1, f"{w}/import.json", r2)
# A record with a link as its path is refused before it is read.
os.symlink(r1, f"{w}/rlink.json")
refused("not_a_file", "evidence", f"{w}/rlink.json")
# Signature policy: a record without the post-quantum half is refused when it is required; one with it passes.
refused("pq_required", "evidence", r1, "--require-pq")
rq, _ = result("rq", "kq", A, pq=True)
assert json.loads(run("evidence", rq, "--require-pq")[0])["kind"] == "result"

# --- 6. Limits and usage --------------------------------------------------------------------------------------
os.mkdir(f"{w}/full")
for i in range(1000):
    os.link(r1, f"{w}/full/{i:04}.json")
assert run("evidence", f"{w}/full")[0].count("\n") == 1000
os.link(r1, f"{w}/full/1000.json")
refused("too_many_files", "evidence", f"{w}/full")
run("evidence", code=2)
run("evidence-check", code=2)
run("evidence-check", lines_file, lines_file, code=2)
# An option the command does not take stops it: a mistyped --require-pq must not drop the requirement, and must
# not take the next file name as its value. The same for the model option given twice.
for args, why in ((["evidence", "--requir-pq", r1, r2], 'unknown option "--requir-pq"'),
                  (["evidence", r1, "--model", model], 'unknown option "--model"'),
                  (["evidence", rm, "--model-file", other, "--model-file", model],
                   'option "--model-file" given more than once'),
                  (["evidence", r1, "--now", "x"], 'unknown option "--now"'),
                  (["evidence-check", lines_file, "--require-pq"], 'unknown option "--require-pq"')):
    out, err = run(*args, code=2)
    assert out == "" and err.startswith(f"error: {why}\n"), (args, out, err)
# A file name with a terminal escape sequence comes back escaped, never as raw control bytes.
evil = write("bad\x1b[31m.json", "not a record")
err = refused("bad_json", "evidence", evil)
assert "\x1b" not in err and "\\u{1b}" in err, repr(err)
print("PASS: nbs_evidence_check")
PY
