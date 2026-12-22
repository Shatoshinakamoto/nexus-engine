#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_local_pick_check.sh
# Purpose: gate for NBS-47 (the smallest installed model that meets a minimum score on THIS computer) with the real
#          nexus-bench binary: three weight files of different sizes get signed results, and `host pick` must name
#          the smallest one that reaches the floor. Expected answers are worked out by hand below.
#          With NBS_REAL_DIR (a folder holding rec/ with real signed results and models/ with the real weight file)
#          the same command is also checked against a real model and its real GSM8K run.
# Security: CWE-345 (results of another key, an old run, a hidden newer bad run and a renamed file never win),
#          CWE-59 (a link in the models folder is not followed), CWE-636 (no candidate passes = exit 1).
#          Everything lives in a mktemp folder that is removed at the end; keys are throwaway. No network, no GPU.
# Inputs: NEXUS_BENCH_BIN, NEXUS_SHARE_BIN (optional, built binaries), NBS_REAL_DIR (optional).
# Output: PASS line, exit 0; anything else is a failure.
# Dependencies: bash, cargo, python3 (standard library, run with -I).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -z "${NEXUS_BENCH_BIN:-}" ]; then cargo build -q -p nexus-bench; fi
if [ -z "${NEXUS_SHARE_BIN:-}" ]; then cargo build -q -p nexus-share; fi
B="$(realpath "${NEXUS_BENCH_BIN:-${CARGO_TARGET_DIR:-target}/debug/nexus-bench}")"
S="$(realpath "${NEXUS_SHARE_BIN:-${CARGO_TARGET_DIR:-target}/debug/nexus-share}")"
W="$(mktemp -d)" # SECURITY: private scratch folder (CWE-377)
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$B" "$S" "$W" "${NBS_REAL_DIR:-}" <<'PY'
import glob, json, os, subprocess, sys
b, s, w, real = sys.argv[1:5]
NOW = "2026-12-22T12:00:00Z"
os.mkdir(f"{w}/rec"); os.mkdir(f"{w}/models")

def run(*args, ok=(0,), exe=b):
    p = subprocess.run([exe, *args], capture_output=True, text=True)
    assert p.returncode in ok, (args, p.returncode, p.stdout, p.stderr)
    return json.loads(p.stdout) if p.stdout else p.stderr

# Three installed models: 1,000 bytes, 300 KiB (more than one 256 KiB chunk) and 600 KiB.
sizes = {"small.gguf": 1000, "middle.gguf": 300 * 1024, "large.safetensors": 600 * 1024}
cid = {}
for name, n in sizes.items():
    open(f"{w}/models/{name}", "wb").write(os.urandom(n))
    cid[name] = run("cid", f"{w}/models/{name}", exe=s)["cid"]      # the share tool's own content id
open(f"{w}/models/notes.txt", "w").write("not a model")
os.symlink(f"{w}/models/large.safetensors", f"{w}/models/link.gguf")  # must be ignored
os.mkdir(f"{w}/models/sub.gguf")                                      # a folder is not a model

def result(node, model, right, at, name):
    """Signs a 100-item gsm8k run of key `node` for `model` with `right` correct answers."""
    src, out = f"{w}/{name}.src", f"{w}/rec/{name}.json"
    json.dump({"format": "nexus-bench-result-v1", "model_cid": cid[model], "model_name": model, "benchmark": "gsm8k",
        "benchmark_version": "1", "data_sha256": "a" * 64, "config": {"shots": 0, "chain_of_thought": True,
        "tools": False, "thinking": "off", "temperature_milli": 0, "seed": 1, "harness": "gate", "harness_version": "1"},
        "value_micro": right * 10000, "n_items": 100, "item_scores_micro": [1000000 * (i < right) for i in range(100)],
        "hardware": "cpu-avx2-32g", "created_at": at}, open(src, "w"))
    run("sign-result", src, "--key-dir", f"{w}/k-{node}", "--out", out)
    return json.load(open(out))["sig"]["public_key"]

day = "2026-12-21T00:00:00Z"
ME = result("me", "small.gguf", 40, day, "s1")
result("me", "middle.gguf", 70, day, "m1")
result("me", "large.safetensors", 90, day, "l1")
OTHER = result("other", "small.gguf", 99, day, "s-other")     # another computer's better run of the small model

def pick(*extra, key=ME, src=("--models-dir", f"{w}/models")):
    o = run("host", "pick", f"{w}/rec", *src, "--key", key, "--benchmark", "gsm8k", "--now", NOW, *extra, ok=(0, 1))
    return (o["pick"] or {}).get("name"), {r["name"]: r["reason"] for r in o["refused"]}, o

name, why, o = pick("--min", "0.3")
assert name == "small.gguf" and why == {} and o["pick"]["bytes"] == 1000, o
assert o["pick"]["model_cid"] == cid["small.gguf"] and o["pick"]["met"]["value_micro"] == 400000, o
name, why, o = pick("--min", "0.65")
assert name == "middle.gguf" and why == {"small.gguf": "below_minimum"}, o
assert o["pick"]["model_cid"] == cid["middle.gguf"], o        # a multi-chunk file hashes like the share tool
print("smallest model that meets the floor is picked; the other computer's 99 % does not lift the small one")
assert pick("--min", "0.9")[0] == "large.safetensors"         # inclusive
name, why, _ = pick("--min", "0.95")
assert name is None and set(why) == set(sizes), why           # links, folders and notes.txt are not candidates
assert pick("--min", "0.65", "--confident")[0] == "large.safetensors"   # 70 of 100 proves only 0.60
assert pick("--min", "0.3", "--max-age-days", "1")[1]["small.gguf"] == "result_too_old"
assert pick("--min", "0.3", "--hardware", "gpu-24g")[1]["small.gguf"] == "no_result"
assert pick("--min", "0.95", key=OTHER)[0] == "small.gguf"    # each computer believes only its own key
print("--confident, age, hardware and key are respected")
result("me", "middle.gguf", 20, "2026-12-22T01:00:00Z", "m2")  # a newer bad run of the middle model
assert pick("--min", "0.65")[0] == "large.safetensors"
print("the newest run of a model decides")
# A file renamed to a better model's name keeps its own content id, so the name wins nothing.
os.replace(f"{w}/models/small.gguf", f"{w}/models/large2.safetensors")
name, why, _ = pick("--min", "0.85")
assert name == "large.safetensors" and why["large2.safetensors"] == "below_minimum", (name, why)
# The same answer from a candidates file; bad files and bad arguments fail closed.
cf = f"{w}/cands.json"
json.dump([{"name": n, "model_cid": c, "bytes": sizes[n]} for n, c in cid.items()], open(cf, "w"))
assert pick("--min", "0.85", src=("--candidates", cf))[0] == "large.safetensors"
json.dump([{"name": "x", "model_cid": "not-a-cid", "bytes": 1}], open(cf, "w"))
assert "bad_candidates" in run("host", "pick", f"{w}/rec", "--candidates", cf, "--key", ME, "--benchmark", "gsm8k",
                               "--min", "0.5", ok=(1,))
base = ["host", "pick", f"{w}/rec", "--models-dir", f"{w}/models", "--benchmark", "gsm8k"]
assert "bad_key" in run(*base, "--key", "zz", "--min", "0.5", ok=(1,))
assert "bad_args" in run(*base, "--key", ME, "--min", "nan", ok=(1,))
assert "unknown_benchmark" in run("host", "pick", f"{w}/rec", "--models-dir", f"{w}/models", "--key", ME,
                                  "--benchmark", "no-such-benchmark", "--min", "0.5", ok=(1,))
print("renamed file, bad candidates, bad key, NaN and unknown benchmark refused")

if real:
    recs = sorted(glob.glob(f"{real}/rec/*.json"))
    key = json.load(open(recs[0]))["sig"]["public_key"]
    g = json.load(open(f"{real}/rec/gsm8k.json"))
    at = ["--now", "2026-12-22T12:00:00Z"]
    args = ["host", "pick", f"{real}/rec", "--models-dir", f"{real}/models", "--key", key, "--benchmark", "gsm8k"]
    o = run(*args, "--min", str(g["value_micro"] / 1e6), *at)
    assert o["pick"]["model_cid"] == g["model_cid"] and o["pick"]["met"]["value_micro"] == g["value_micro"], o
    o2 = run(*args, "--min", str(g["value_micro"] / 1e6 + 0.01), *at, ok=(1,))
    assert o2["pick"] is None and o2["refused"][0]["reason"] == "below_minimum", o2
    print(f"real model: {o['pick']['name']} ({o['pick']['bytes']} bytes) picked at its real GSM8K score "
          f"{g['value_micro'] / 1e4:.0f} %, refused one point above")
PY
echo "PASS: nbs_local_pick_check"
