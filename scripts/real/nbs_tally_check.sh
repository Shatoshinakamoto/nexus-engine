#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_tally_check.sh
# Purpose: gate for NBS-33 (local verdicts and each peer's own reputation tally) with the real nexus-bench binary:
#          one job, four providers' signed results, signed re-run claims with real draws, then `queue tally`.
#          Expected verdicts are worked out by hand below:
#            honest: producer 60/100; verifier re-runs 58/100 (2 % differ, inside tolerance)        -> confirmed
#            cheat:  producer claims 95/100; verifier and tiebreak both get the same 30/100         -> rejected, strike,
#                                                                                                      a re-run stands
#            feud:   producer 50/100; one verifier gets 20/100, nobody else re-ran                  -> disputed, no strike
#            split:  producer 80/100; two re-runs disagree with it and with each other              -> disputed, no strike
#            alone:  nobody re-ran it                                                               -> unchecked
#          and: a key that is not admitted, a self-check, a ticket for another result and a tampered claim change
#          nothing; a producer key the peer does not admit is no voice for its own result, so one admitted helper
#          can't get an honest verifier struck, while two admitted keys that collude can (the stated limit).
# Security: CWE-345 (votes only from admitted keys, never from the producer; a rejection or a strike needs two
#          admitted keys whose runs match), CWE-347 (a tampered claim is skipped and counted; a verify vote needs
#          its own winning draw).
#          Everything lives in a mktemp folder that is removed at the end; keys are throwaway. No network, no GPU.
# Inputs: NEXUS_BENCH_BIN (optional, a built nexus-bench; otherwise it is built).
# Output: PASS line, exit 0; anything else is a failure.
# Dependencies: bash, cargo (only without NEXUS_BENCH_BIN), python3 (standard library, run with -I).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -z "${NEXUS_BENCH_BIN:-}" ]; then cargo build -q -p nexus-bench; fi
B="$(realpath "${NEXUS_BENCH_BIN:-${CARGO_TARGET_DIR:-target}/debug/nexus-bench}")"
W="$(mktemp -d)" # SECURITY: private scratch folder (CWE-377)
trap 'rm -rf -- "$W"' EXIT
python3 -I - "$B" "$W" <<'PY'
import json, os, subprocess, sys
b, w = sys.argv[1:3]
os.mkdir(f"{w}/rec")
MODEL = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"

def run(*args, ok=(0,)):
    p = subprocess.run([b, *args], capture_output=True, text=True)
    assert p.returncode in ok, (args, p.returncode, p.stdout, p.stderr)
    return json.loads(p.stdout) if p.stdout else p.stderr

def sign(kind, node, body, name):
    src, out = f"{w}/{name}.src", f"{w}/rec/{name}.json"
    json.dump(body, open(src, "w"))
    return run(*kind, src, "--key-dir", f"{w}/k-{node}", "--out", out)

def key(node):
    return run("queue", "draw", "--result-cid", MODEL, "--permille", "0", "--key-dir", f"{w}/k-{node}")["node_key"]

def result(node, right, at, name, items=None):
    """A signed 100-item gsm8k run of key `node` with the first `right` answers correct; returns its CID."""
    sign(("sign-result",), node, {"format": "nexus-bench-result-v1", "model_cid": MODEL, "model_name": "m",
        "benchmark": "gsm8k", "benchmark_version": "1", "data_sha256": "a" * 64, "config": {"shots": 0,
        "chain_of_thought": True, "tools": False, "thinking": "off", "temperature_milli": 0, "seed": 1,
        "harness": "gate", "harness_version": "1"}, "value_micro": right * 10000, "n_items": 100,
        "item_scores_micro": items or [1000000 * (i < right) for i in range(100)], "hardware": "cpu", "created_at": at},
        name)
    return cid_of(name)

def cid_of(name):
    # The tally names results by the CID of the signed bytes; `queue tally` over one file prints it.
    return run("queue", "tally", f"{w}/rec/{name}.json")["findings"][0]["result_cid"]

def claim(node, role, target, at, until, name, ticket_for=None):
    body = {"format": "nexus-bench-claim-v1", "job_cid": JOB, "shard": 0, "role": role, "node_key": key(node),
            "claimed_at": at, "expires_at": until, "result_cid": target}
    if role == "verify":
        d = run("queue", "draw", "--result-cid", ticket_for or target, "--permille", "1000", "--key-dir", f"{w}/k-{node}")
        assert d["wins"], d
        body["ticket"] = d["ticket"]
    sign(("queue", "sign-claim"), node, body, name)

JOB = sign(("queue", "sign-job"), "submitter", {"format": "nexus-bench-job-v1", "model_cid": MODEL, "pack_cid": MODEL,
    "benchmark": "gsm8k", "tier": "quick", "shards": 1, "needs": {"disk_mb": 1, "ram_mb": 1, "vram_mb": 0,
    "modality": "text"}, "verify_permille": 1000, "posted_at": "2026-12-22T08:00:00Z"}, "job")["cid"]

T0, C0, C1, T1 = "2026-12-22T08:30:00Z", "2026-12-22T09:00:00Z", "2026-12-22T09:50:00Z", "2026-12-22T09:20:00Z"
honest = result("honest", 60, T0, "p-honest")
cheat = result("cheat", 95, T0, "p-cheat")
feud = result("feud", 50, T0, "p-feud")
split = result("split", 80, T0, "p-split")
alone = result("alone", 70, T0, "p-alone")

# v1 re-runs honest (58 right: 2 items differ), cheat (30 right) and feud (20 right) in three separate claims.
# Each claim's window holds exactly one of v1's results, so every vote has its own re-run.
result("v1", 58, "2026-12-22T09:10:00Z", "r-v1-honest")
claim("v1", "verify", honest, "2026-12-22T09:06:00Z", "2026-12-22T09:14:00Z", "c-v1-honest")
rerun_a = result("v1", 30, "2026-12-22T10:10:00Z", "r-v1-cheat")
claim("v1", "verify", cheat, "2026-12-22T10:06:00Z", "2026-12-22T10:14:00Z", "c-v1-cheat")
result("v1", 20, "2026-12-22T11:10:00Z", "r-v1-feud")
claim("v1", "verify", feud, "2026-12-22T11:06:00Z", "2026-12-22T11:14:00Z", "c-v1-feud")
# v2 breaks the tie on cheat: 30 right too.
rerun_b = result("v2", 30, T1, "r-v2-cheat")
claim("v2", "tiebreak", cheat, C0, C1, "c-v2-cheat")
# split: v1 gets the first 20 right, v2 the last 20. Both disagree with the producer and with each other.
result("v1", 20, "2026-12-22T12:10:00Z", "r-v1-split")
claim("v1", "verify", split, "2026-12-22T12:06:00Z", "2026-12-22T12:14:00Z", "c-v1-split")
result("v2", 20, "2026-12-22T12:10:00Z", "r-v2-split", items=[1000000 * (i >= 80) for i in range(100)])
claim("v2", "tiebreak", split, "2026-12-22T12:06:00Z", "2026-12-22T12:14:00Z", "c-v2-split")
# Must change nothing: cheat "verifies" itself; a stranger (not admitted) confirms cheat; v2 uses a ticket drawn for
# another result on feud.
result("cheat", 95, T1, "r-cheat-self")
claim("cheat", "verify", cheat, C0, C1, "c-cheat-self")
result("stranger", 95, T1, "r-stranger")
claim("stranger", "verify", cheat, C0, C1, "c-stranger")
claim("v2", "verify", feud, C0, C1, "c-v2-wrong-ticket", ticket_for=honest)  # v2 has a result in this window

K = {n: key(n) for n in ("honest", "cheat", "feud", "split", "alone", "v1", "v2", "stranger")}
adm = ",".join(K[n] for n in ("honest", "cheat", "feud", "split", "alone", "v1", "v2"))
t = run("queue", "tally", f"{w}/rec", "--admitted", adm)
f = {x["result_cid"]: x for x in t["findings"]}
assert f[honest]["verdict"] == "confirmed" and f[honest]["votes_for"] == [K["v1"]] and not f[honest]["strikes"], f[honest]
assert f[cheat]["verdict"] == "rejected" and sorted(f[cheat]["votes_against"]) == sorted([K["v1"], K["v2"]]), f[cheat]
assert f[cheat]["strikes"] == [K["cheat"]] and f[cheat]["votes_for"] == [], f[cheat]
assert f[cheat]["replaced_by"] == min(rerun_a, rerun_b), f[cheat]      # the re-run that stands instead
assert all(x["replaced_by"] is None for c, x in f.items() if c != cheat), f
assert f[split]["verdict"] == "disputed" and len(f[split]["votes_against"]) == 2 and not f[split]["strikes"], f[split]
assert f[feud]["verdict"] == "disputed" and f[feud]["votes_against"] == [K["v1"]] and not f[feud]["strikes"], f[feud]
assert f[alone]["verdict"] == "unchecked", f[alone]
k = t["keys"]
assert k[K["cheat"]]["strikes"] == 1 and k[K["cheat"]]["rejected"] == 1, k[K["cheat"]]
assert k[K["honest"]] == {"confirmed": 1, "rejected": 0, "disputed": 0, "unchecked": 0, "checks": 0, "strikes": 0}, k[K["honest"]]
assert k[K["v1"]]["checks"] == 2 and k[K["v1"]]["strikes"] == 0 and k[K["v2"]]["checks"] == 1, (k[K["v1"]], k[K["v2"]])
assert sum(s["strikes"] for s in k.values()) == 1, k
assert t["unused_claims"] == 3 and t["skipped_unverified"] == 0, t       # self-check, stranger, wrong ticket
# Keys typed in upper case are the same keys (records carry lower-case hex).
assert run("queue", "tally", f"{w}/rec", "--admitted", adm.upper())["findings"] == t["findings"], "upper-case key list"
print("confirmed, rejected (two matching re-runs, producer struck), disputed (one objector, or two that differ), unchecked")

# With the stranger admitted too, its made-up agreement is one voice: 2 against, 1 for -> two voices each -> disputed.
t2 = run("queue", "tally", f"{w}/rec", "--admitted", adm + "," + K["stranger"])
f2 = {x["result_cid"]: x for x in t2["findings"]}
assert f2[cheat]["verdict"] == "disputed" and not f2[cheat]["strikes"], f2[cheat]
print("whom a peer admits changes its own verdict: admitting the cheat's friend turns the rejection into a dispute")

# The producer's key is no voice for its own result unless the peer admits it. Here the peer admits the honest
# verifier v1 and the cheat's helper only: one helper against one verifier is a dispute, and nobody is struck.
t5 = run("queue", "tally", f"{w}/rec", "--admitted", K["v1"] + "," + K["stranger"])
f5 = {x["result_cid"]: x for x in t5["findings"]}
assert f5[cheat]["verdict"] == "disputed" and not f5[cheat]["strikes"], f5[cheat]
assert f5[honest]["verdict"] == "confirmed", f5[honest]                # an agreeing re-run needs no producer voice
# The stated limit: a peer that admits BOTH the cheat and its helper sees two matching runs against v1.
t6 = run("queue", "tally", f"{w}/rec", "--admitted", ",".join(K[n] for n in ("cheat", "v1", "stranger")))
f6 = {x["result_cid"]: x for x in t6["findings"]}
assert f6[cheat]["verdict"] == "confirmed" and f6[cheat]["strikes"] == [K["v1"]], f6[cheat]
print("a free producer key plus one admitted helper strikes nobody; two admitted keys that collude do (admit with care)")

# A stricter tolerance turns the honest re-run (2 items differ) into a lone objection.
t3 = run("queue", "tally", f"{w}/rec", "--admitted", adm, "--tolerance", "1000")
assert {x["result_cid"]: x for x in t3["findings"]}[honest]["verdict"] == "disputed", t3

# A claim changed after signing is skipped and counted, and the verdict it carried is gone.
p = f"{w}/rec/c-v2-cheat.json"
raw = open(p).read(); assert '"role":"tiebreak"' in raw
open(p, "w").write(raw.replace("09:50:00Z", "09:51:00Z"))
t4 = run("queue", "tally", f"{w}/rec", "--admitted", adm)
assert t4["skipped_unverified"] == 1 and {x["result_cid"]: x for x in t4["findings"]}[cheat]["verdict"] == "disputed", t4
run("queue", "tally", f"{w}/rec", "--tolerance", "1001", ok=(1,))
print("stricter tolerance, a tampered claim and a bad flag behave as stated")
PY
echo "PASS: nbs_tally_check"
