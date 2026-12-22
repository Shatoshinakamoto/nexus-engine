#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_host_check.sh
# Purpose: gate for NBS-43/44 (per-hardware host cards and the minimum-score peer filter) with the real
#          nexus-bench binary: four nodes sign results for one model, sign host cards, and `host check` must list
#          exactly the peers a requester may use. Expected answers are worked out by hand below.
# Security: CWE-347 (a changed card must not verify), CWE-345 (unconfirmed, hidden and foreign results refused).
#          Everything lives in a mktemp folder that is removed at the end; keys are throwaway. No network, no GPU.
# Inputs: NEXUS_BENCH_BIN (optional, a built binary). Output: PASS line, exit 0; anything else is a failure.
# Dependencies: bash, cargo, python3 (standard library, run with -I).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -z "${NEXUS_BENCH_BIN:-}" ]; then cargo build -q -p nexus-bench; fi
B="$(realpath "${NEXUS_BENCH_BIN:-${CARGO_TARGET_DIR:-target}/debug/nexus-bench}")"
W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$B" "$W" <<'PY'
import json, os, subprocess, sys
b, w = sys.argv[1:3]
CID = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
NOW = "2026-12-22T12:00:00Z"
os.mkdir(f"{w}/rec")

def run(*args, ok=(0,)):
    p = subprocess.run([b, *args], capture_output=True, text=True)
    assert p.returncode in ok, (args, p.returncode, p.stdout, p.stderr)
    return json.loads(p.stdout) if p.stdout else p.stderr

def result(node, right, hw, at, name):
    """Signs a 100-item gsm8k run of `node` with `right` correct answers."""
    src, out = f"{w}/{name}.src", f"{w}/rec/{name}.json"
    json.dump({"format": "nexus-bench-result-v1", "model_cid": CID, "model_name": "gate model", "benchmark": "gsm8k",
        "benchmark_version": "1", "data_sha256": "a" * 64, "config": {"shots": 0, "chain_of_thought": True,
        "tools": False, "thinking": "off", "temperature_milli": 0, "seed": 1, "harness": "gate", "harness_version": "1"},
        "value_micro": right * 10000, "n_items": 100, "item_scores_micro": [1000000 * (i < right) for i in range(100)],
        "hardware": hw, "created_at": at}, open(src, "w"))
    run("sign-result", src, "--key-dir", f"{w}/k-{node}", "--out", out)
    return out

def card(node, *results):
    out = f"{w}/rec/card-{node}.json"
    return run("host", "sign", *results, "--key-dir", f"{w}/k-{node}", "--out", out, "--now", NOW)["node_key"]

day = "2026-12-21T00:00:00Z"
a1 = result("a", 80, "gpu-24g", day, "a1")
b1 = result("b", 79, "cpu-avx2-32g", day, "b1")
c1 = result("c", 95, "gpu-24g", day, "c1")           # c's good run ...
A, B, C = card("a", a1), card("b", b1), card("c", c1)
result("c", 30, "gpu-24g", "2026-12-22T01:00:00Z", "c2")  # ... and a newer bad one its card leaves out
d1 = result("d", 50, "gpu-8g", day, "d1")
D = card("d", d1)

def check(*extra):
    o = run("host", "check", f"{w}/rec", "--model", CID, "--benchmark", "gsm8k", "--now", NOW, *extra, ok=(0, 1))
    return {p["node_key"] for p in o["peers"]}, {r["node_key"]: r["reason"] for r in o["refused"]}, o

peers, why, _ = check("--min", "0.75")
assert peers == {A, B} and why == {C: "newest_result_not_listed", D: "below_minimum"}, (peers, why)
print("minimum 0.75: two peers on different hardware; hidden bad run and low score refused")
peers, why, _ = check("--min", "0.75", "--confident")
assert peers == set() and why[A] == "below_minimum", (peers, why)   # Wilson lower bound of 80/100 is 0.711
assert check("--min", "0.70", "--confident")[0] == {A, B}  # 79 of 100 has the lower bound 0.7002
assert check("--min", "0.705", "--confident")[0] == {A}
print("--confident: 80 of 100 does not prove 0.75")
peers, why, _ = check("--min", "0.75", "--confirmed", "1", "--admitted", f"{A},{B}")
assert peers == {A, B}, (peers, why)                 # 79 and 80 right: 99 % the same items
peers, why, _ = check("--min", "0.75", "--confirmed", "1", "--admitted", f"{D}")
assert peers == set() and why[A] == "not_confirmed", (peers, why)
print("--confirmed: admitted peers on other hardware confirm accuracy; a disagreeing one does not")
assert "missing_admitted" in run("host", "check", f"{w}/rec", "--model", CID, "--benchmark", "gsm8k", "--min", "0.5",
                                 "--confirmed", "1", ok=(1,))
assert check("--min", "0.75", "--max-age-days", "1")[1][A] == "result_too_old"
# A node can't make a card from someone else's result, and a changed card does not verify.
assert "result_of_another_node" in run("host", "sign", c1, "--key-dir", f"{w}/k-d", "--out", f"{w}/x.json", ok=(1,))
t = open(f"{w}/rec/card-a.json").read().replace("gpu-24g", "gpu-48g")
open(f"{w}/bad.json", "w").write(t)
assert run("host", "verify", f"{w}/bad.json", ok=(1,))[0]["ok"] is False
assert run("host", "verify", f"{w}/rec/card-a.json")[0]["node_key"] == A
print("foreign result and changed card refused")
PY
echo "PASS: nbs_host_check"
