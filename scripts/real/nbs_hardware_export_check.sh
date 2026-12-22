#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_hardware_export_check.sh
# Purpose: gate for NBS-55 (scores per model and hardware class, `nexus-bench host export` ->
#          `nexus-bench-hardware-v1`) with the real nexus-bench binary. Eight throwaway nodes sign results for two
#          models on three hardware classes, some sign host cards, and the export must be the file worked out by
#          hand below and kept as crates/nexus-bench/tests/data/hardware-export-v1.json (the shared example for
#          other readers of the format). Keys and record ids never enter the file, so it is the same on every run.
# Security: CWE-345 (one voice per key: the newest run decides, a lucky older run or a card that hides a newer
#          run gives nothing; --admitted and --cards-only narrow who counts; a changed record is skipped),
#          CWE-613 (old and future-dated runs count for nobody), CWE-20 (bad flags and a changed export file are
#          refused), CWE-178 (keys in upper case are the same keys). An existing output file is never replaced.
#          Everything lives in a mktemp folder that is removed at the end; keys are throwaway. No network, no GPU.
# Inputs: NEXUS_BENCH_BIN (optional, a built binary); NBS_WRITE_HARDWARE_VECTOR=1 rewrites the example file after
#          an intended change (review the diff before committing it).
# Output: PASS line, exit 0; anything else is a failure.
# Dependencies: bash, cargo, python3 (standard library, run with -I).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -z "${NEXUS_BENCH_BIN:-}" ]; then cargo build -q -p nexus-bench; fi
B="$(realpath "${NEXUS_BENCH_BIN:-${CARGO_TARGET_DIR:-target}/debug/nexus-bench}")"
V="$(realpath crates/nexus-bench/tests/data)/hardware-export-v1.json"
W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$B" "$W" "$V" "${NBS_WRITE_HARDWARE_VECTOR:-0}" <<'PY'
import json, os, shutil, subprocess, sys
b, w, vector, write_vector = sys.argv[1:5]
A = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"   # model A
M2 = "bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa"  # model B (sorts after A)
NOW, DAY = "2026-12-22T12:00:00Z", "2026-12-21T00:00:00Z"
os.mkdir(f"{w}/rec")
keys = {}

def run(*args, ok=(0,)):
    p = subprocess.run([b, *args], capture_output=True, text=True)
    assert p.returncode in ok, (args, p.returncode, p.stdout, p.stderr)
    return json.loads(p.stdout) if p.stdout else p.stderr

def result(node, name, right, hw, at=DAY, model=A, bench="gsm8k", version="1", micro=None, usage=None, items=100):
    """Signs an `items`-item run of `node`: `right` correct answers, or the raw value `micro` without item scores."""
    src, out = f"{w}/{name}.src", f"{w}/rec/{name}.json"
    r = {"format": "nexus-bench-result-v1", "model_cid": model, "model_name": "gate model", "benchmark": bench,
         "benchmark_version": version, "data_sha256": "a" * 64, "config": {"shots": 0, "chain_of_thought": True,
         "tools": False, "thinking": "off", "temperature_milli": 0, "seed": 1, "harness": "gate",
         "harness_version": "1"}, "n_items": items, "hardware": hw, "created_at": at}
    if micro is None:
        r["value_micro"] = right * 1000000 // items
        r["item_scores_micro"] = [1000000 * (i < right) for i in range(items)]
    else:
        r["value_micro"] = micro
    if usage:
        wall_ms, tokens, peak = usage
        r["usage"] = {"wall_ms": wall_ms, "prompt_tokens": 9000, "completion_tokens": tokens}
        if peak:
            r["usage"]["peak_memory_mib"] = peak
    json.dump(r, open(src, "w"))
    keys[node] = run("sign-result", src, "--key-dir", f"{w}/k-{node}", "--out", out)["key"]
    return out

def card(node, *results, now=NOW, days="7"):
    out = f"{w}/rec/card-{node}.json"
    run("host", "sign", *results, "--key-dir", f"{w}/k-{node}", "--out", out, "--now", now, "--days", days)

# --- Model A on gpu-24g: three hosts -------------------------------------------------------------------------
a1 = result("a", "a1", 80, "gpu-24g", usage=(50_000, 2_000, 9_000))               # 40 tokens a second
a2 = result("a", "a2", 60, "gpu-24g", bench="mmlu", usage=(10_000, 100, 9_500))   # 10 tokens a second
card("a", a1, a2)
result("b", "b1", 78, "gpu-24g", usage=(100_000, 2_500, None))                    # 25 tokens a second, no card
c1 = result("c", "c1", 95, "gpu-24g", at="2026-12-20T00:00:00Z")                  # c's lucky older run ...
card("c", c1)                                                                     # ... is all its card lists,
result("c", "c2", 70, "gpu-24g", at="2026-12-22T01:00:00Z")                       # but this newer run decides
# --- Model A on cpu-avx2-32g: two hosts, a second benchmark where smaller is better ---------------------------
d1 = result("d", "d1", 79, "cpu-avx2-32g", usage=(400_000, 2_000, 2_000))         # 5 tokens a second
e1 = result("e", "e1", 77, "cpu-avx2-32g", usage=(250_000, 2_000, 3_000))         # 8 tokens a second
d2 = result("d", "d2", 0, "cpu-avx2-32g", bench="librispeech-clean-wer", micro=50_000)
e2 = result("e", "e2", 0, "cpu-avx2-32g", bench="librispeech-clean-wer", micro=80_000)
card("d", d1, d2, now="2026-12-10T00:00:00Z", days="1")                           # expired long ago
card("e", e1, e2)
# --- Runs that count for nobody ------------------------------------------------------------------------------
result("f", "f1", 50, "gpu-8g", at="2026-11-01T00:00:00Z")                        # older than 30 days
result("g", "g1", 99, "gpu-24g", at="2026-12-23T00:00:00Z")                       # dated in the future
result("h", "h1", 99, "gpu-24g", version="0")                                     # another benchmark version
result("i", "i1", 4, "gpu-24g", items=4)                                          # four easy items: "100 %"
# --- Model B: one run of node a ------------------------------------------------------------------------------
result("a", "a3", 30, "gpu-24g", model=M2)
# --- Files that are not records ------------------------------------------------------------------------------
signed = open(a1).read()
assert '"value_micro":800000' in signed
open(f"{w}/rec/changed.json", "w").write(signed.replace('"value_micro":800000', '"value_micro":990000'))
open(f"{w}/rec/note.json", "w").write("not a record")

def export(name, *extra, src=None):
    out = f"{w}/{name}.json"
    summary = run("host", "export", *(src or [f"{w}/rec"]), "--out", out, "--now", NOW, *extra)
    return json.load(open(out)), summary, out

def classes(f, model=0):
    return {c["class"]: c for c in f["models"][model]["hardware"]}

def rows(c):
    return {r["benchmark"]: r for r in c["benchmarks"]}

# 1. The plain export: every signer counts.
f, s, plain = export("plain")
assert s["results"] == 14 and s["cards"] == 4 and s["skipped_files"] == 2, s
assert s["left_out"] == {"unknown_benchmark": 0, "other_version": 1, "not_admitted": 0, "superseded": 1, "stale": 2,
                         "too_few_items": 1, "not_on_card": 0, "classes_cut": 0}, s
assert (s["models"], s["classes"], s["rows"]) == (2, 3, 5), s
assert (f["format"], f["created_at"], f["max_age_days"], f["min_items"]) == ("nexus-bench-hardware-v1", NOW, 30, 100)
assert f["admitted_only"] is False and f["cards_only"] is False
assert [m["model"] for m in f["models"]] == [A, M2]
assert [c["class"] for c in f["models"][0]["hardware"]] == ["gpu-24g", "cpu-avx2-32g"]   # most hosts first
gpu, cpu = classes(f)["gpu-24g"], classes(f)["cpu-avx2-32g"]
assert (gpu["hosts"], gpu["hosts_with_card"]) == (3, 1), gpu      # only a's card lists a run that counts
assert (gpu["peak_memory_mib"], gpu["memory_hosts"]) == (9500, 1)  # a's largest peak; b and c reported none
g = rows(gpu)["gsm8k"]
# Values worst first: c 0.70 (its newer run), b 0.78, a 0.80. The middle host decides.
assert (g["hosts"], g["value_micro"], g["worst_micro"], g["best_micro"]) == (3, 780000, 700000, 800000), g
assert g["gap_milli"] == 780, g                                   # 0.78 between floor 0 and ceiling 1
assert (g["tokens_per_second"], g["speed_hosts"]) == (25.0, 2), g  # of the two that signed usage, the slower
assert (g["min_items"], g["newest"], g["lower_is_better"]) == (100, "2026-12-22T01:00:00Z", False), g
assert (g["title"], g["unit"]) == ("GSM8K", "fraction"), g
m = rows(gpu)["mmlu"]
assert (m["hosts"], m["value_micro"], m["tokens_per_second"], m["speed_hosts"]) == (1, 600000, 10.0, 1), m
assert (cpu["hosts"], cpu["hosts_with_card"]) == (2, 1), cpu      # d's card has expired
assert (cpu["peak_memory_mib"], cpu["memory_hosts"]) == (3000, 2)  # of two hosts the larger peak
g = rows(cpu)["gsm8k"]
assert (g["value_micro"], g["worst_micro"], g["best_micro"]) == (770000, 770000, 790000), g   # of two the worse
assert (g["tokens_per_second"], g["speed_hosts"]) == (5.0, 2), g
x = rows(cpu)["librispeech-clean-wer"]
assert x["lower_is_better"] is True and "tokens_per_second" not in x and x["speed_hosts"] == 0, x
assert (x["value_micro"], x["worst_micro"], x["best_micro"]) == (80000, 80000, 50000), x      # larger error = worse
# Log scale between the registry's bounds 1.0 and 0.015: ln(1/0.08) / ln(1/0.015) = 0.6014.
assert x["gap_milli"] == 601, x
two = classes(f, 1)["gpu-24g"]
assert (two["hosts"], rows(two)["gsm8k"]["value_micro"]) == (1, 300000), two
assert "peak_memory_mib" not in two and two["memory_hosts"] == 0
print("plain export: middle host per class, newest run per key, old/future/other-version/tiny runs left out")

# 2. The file is the committed example, byte for byte, and the reference reader accepts it.
if write_vector == "1":
    shutil.copyfile(plain, vector)
    print("example file rewritten:", vector)
assert open(plain, "rb").read() == open(vector, "rb").read(), "export differs from the committed example file"
chk = run("host", "export-check", plain)
assert chk == {"ok": True, "format": "nexus-bench-hardware-v1", "scoring_version": f["scoring_version"],
               "created_at": NOW, "max_age_days": 30, "min_items": 100, "admitted_only": False, "cards_only": False,
               "models": 2, "classes": 3, "rows": 5}, chk
print("export equals the committed example file; reference reader accepts it")

# 3. The same records given one by one in the opposite order: the same bytes.
files = sorted(os.listdir(f"{w}/rec"), reverse=True)
_, _, again = export("reversed", src=[f"{w}/rec/{n}" for n in files])
assert open(again, "rb").read() == open(plain, "rb").read()
print("input order does not matter")

# 4. --cards-only: a run counts only when a live card of its signer lists it.
f, s, cards_only = export("cards", "--cards-only")
assert f["cards_only"] is True and [m["model"] for m in f["models"]] == [A], f   # no card covers model B
assert s["left_out"]["not_on_card"] == 5, s                       # b1, c2, d1, d2 and a's run of model B
gpu, cpu = classes(f)["gpu-24g"], classes(f)["cpu-avx2-32g"]
assert (gpu["hosts"], gpu["hosts_with_card"], rows(gpu)["gsm8k"]["value_micro"]) == (1, 1, 800000), gpu
assert (cpu["hosts"], cpu["hosts_with_card"], rows(cpu)["gsm8k"]["value_micro"]) == (1, 1, 770000), cpu
assert rows(cpu)["librispeech-clean-wer"]["value_micro"] == 80000
run("host", "export-check", cards_only)
print("--cards-only: the hidden newer run, the expired card and hosts without a card give nothing")

# 5. --admitted: only the caller's own choice of keys counts; upper case is the same key.
f, s, _ = export("admitted", "--admitted", f"{keys['a'].upper()},{keys['b']}")
assert f["admitted_only"] is True and s["left_out"]["not_admitted"] == 9 and s["left_out"]["superseded"] == 0, s
gpu = classes(f)["gpu-24g"]
assert list(classes(f)) == ["gpu-24g"] and gpu["hosts"] == 2, f
assert rows(gpu)["gsm8k"]["value_micro"] == 780000                # a 0.80 and b 0.78: of two the worse
assert [m["model"] for m in f["models"]] == [A, M2]
print("--admitted: two admitted keys count, also when typed in upper case")

# 6. --max-age-days 60 lets the older run in as a third class; the future-dated one stays out.
f, s, _ = export("old", "--max-age-days", "60")
assert [c["class"] for c in f["models"][0]["hardware"]] == ["gpu-24g", "cpu-avx2-32g", "gpu-8g"], f
assert f["max_age_days"] == 60 and s["left_out"]["stale"] == 1, s
print("--max-age-days: an older run counts only when the caller allows that age")

# 6b. --min-items: the four-item run counts only when the caller allows runs that small, and the row says so.
f, s, _ = export("small", "--min-items", "4")
g = rows(classes(f)["gpu-24g"])["gsm8k"]
assert (f["min_items"], g["hosts"], g["min_items"], g["best_micro"]) == (4, 4, 4, 1000000), g
assert g["value_micro"] == 780000 and s["left_out"]["too_few_items"] == 0, (g, s)   # worst first: .70 .78 .80 1.0
f, s, _ = export("large", "--min-items", "101")
assert f["models"] == [] and s["left_out"]["too_few_items"] == 10, s   # every newest run that is not stale
print("--min-items: a tiny run counts only when the caller allows it")

# 7. Refusals: an existing output file, bad flags, nothing to read.
before = open(plain, "rb").read()
assert "out_exists_or_unwritable" in run("host", "export", f"{w}/rec", "--out", plain, "--now", NOW, ok=(1,))
assert open(plain, "rb").read() == before
for extra, code in ((["--max-age-days", "0"], "bad_args"), (["--max-age-days", "3651"], "bad_args"),
                    (["--min-items", "0"], "bad_args"),
                    (["--admitted", "abc"], "bad_key_list"), (["--now", "today"], "bad_time")):
    args = ["host", "export", f"{w}/rec", "--out", f"{w}/never.json", *extra]
    if "--now" not in extra:
        args += ["--now", NOW]
    assert code in run(*args, ok=(1,)), (extra, code)
    assert not os.path.exists(f"{w}/never.json")
os.mkdir(f"{w}/junk")
shutil.copy(f"{w}/rec/changed.json", f"{w}/junk/changed.json")
f, s, empty = export("empty", src=[f"{w}/junk"])
assert f["models"] == [] and s["skipped_files"] == 1 and s["results"] == 0, s
run("host", "export-check", empty)
print("existing output kept; bad flags refused; a changed record gives an empty, valid file")

# 8. The reference reader refuses a changed export file.
def changed(name, edit):
    v = json.load(open(plain))
    edit(v)
    p = f"{w}/{name}.json"
    json.dump(v, open(p, "w"))
    return p

def edit_card_count(v): v["models"][0]["hardware"][0]["hosts_with_card"] = 9
def edit_extra(v): v["models"][0]["hardware"][0]["note"] = "x"
def edit_value(v): v["models"][0]["hardware"][0]["benchmarks"][0]["value_micro"] = 990000
def edit_format(v): v["format"] = "nexus-bench-scores-v1"
def edit_order(v): v["models"].reverse()
def edit_gap(v): v["models"][0]["hardware"][0]["benchmarks"][0]["gap_milli"] = 1001
for name, edit, code in (("e1", edit_card_count, "bad_hardware_entry"), ("e2", edit_extra, "bad_hardware_file"),
                         ("e3", edit_value, "bad_hardware_entry"), ("e4", edit_format, "bad_hardware_format"),
                         ("e5", edit_order, "bad_hardware_entry"), ("e6", edit_gap, "bad_hardware_entry")):
    assert code in run("host", "export-check", changed(name, edit), ok=(1,)), (name, code)
print("reference reader: unknown field, impossible counts, values outside their range, wrong format and order refused")
PY
echo "PASS: nbs_hardware_export_check"
