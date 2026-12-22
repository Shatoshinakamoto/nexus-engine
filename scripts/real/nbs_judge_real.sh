#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_judge_real.sh
# Purpose: gate for NBS-13 (judge runner): a real open-weight judge (Qwen2.5-0.5B-Instruct Q4_K_M, SHA-256 pinned,
#          served by nexus-runtime on loopback) grades a GSM8K answer-correctness calibration set (pinned items, gold
#          grades known by construction), every grade goes through a signed commit-reveal pair, and
#          `nexus-bench judge calibrate` reports the judge's agreement. Also checks the refusals on real records:
#          a same-family reveal, a reveal opened with another grade, a reveal for another commit, require-PQ.
#          The calibration verdict (pass or fail) is a measurement and is reported, not asserted: a 0.5B judge is
#          expected to fail calibration, which is exactly what calibration is for.
# Usage: from the repository root, with `nexus-runtime serve --models-dir DIR --port 11520` running:
#        bash scripts/real/nbs_judge_real.sh   (NBS_ENDPOINT, NBS_ITEMS, NBS_GGUF, NBS_N override the defaults)
# Security: CWE-347/345 (signed pairs, refusals checked), CWE-918 (loopback endpoint only), CWE-78 (no shell
#          strings built from data), mktemp folder removed on exit, set -euo pipefail.
# Dependencies: bash, python3, sha256sum, cargo (target/debug/nexus-bench), a running nexus-runtime.
# =============================================================================
set -euo pipefail
GGUF="${NBS_GGUF:-/tmp/nbs4/models/qwen2.5-0.5b-instruct-q4_k_m.gguf}"
ITEMS="${NBS_ITEMS:-/tmp/nbs4/items/gsm8k/items.jsonl}"
EP="${NBS_ENDPOINT:-http://127.0.0.1:11520}"
N="${NBS_N:-40}"
# SECURITY: the judge weights and the item file are pinned by SHA-256.
test "$(sha256sum "$GGUF" | cut -d' ' -f1)" = 74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db || { echo "GGUF digest mismatch"; exit 1; }
test "$(sha256sum "$ITEMS" | cut -d' ' -f1)" = 65ec5cf44b3b1752e385f1dcd2556a70bc8ed79a93e589393a65bb82cfd42802 || { echo "items digest mismatch"; exit 1; }
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
JUDGE_CID=bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa # the GGUF file CID (archived NBS run)
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
python3 -I scripts/bench/nbs_judge_run.py --bench "$B" --items "$ITEMS" --n "$N" --endpoint "$EP" \
  --model qwen2.5-0.5b-instruct-q4_k_m --judge-cid "$JUDGE_CID" --judge-family qwen2 --key-dir "$W/key" --out "$W/cal"
"$B" judge calibrate "$W/cal" --gold "$W/cal/gold.jsonl" > "$W/calibration.json"
cat "$W/calibration.json"

# Refusals on real records. One real reply, committed twice.
FIRST="$(ls "$W/cal"/*.commit.json | head -1)"; NAME="$(basename "$FIRST" .commit.json)"
R="$W/cal/replies/$NAME"
expect_fail() { local want="$1"; shift; if out="$("$@" 2>&1)"; then echo "accepted: $*"; exit 1; fi
  grep -q "$want" <<<"$out" || { echo "wrong refusal ($out), wanted $want"; exit 1; }; echo "refused as expected: $want"; }
"$B" judge commit --rubric answer-correctness-v1 --judge-model "$JUDGE_CID" --judge-family qwen2 --item "$NAME" \
  --answer "$R.answer.txt" --reply "$R.reply.txt" --key-dir "$W/key" --out "$W/c2.json" --secret-out "$W/s2.json" >/dev/null
# Same family: a Qwen judge may not grade a Qwen candidate (NBS-D6).
expect_fail same_family "$B" judge reveal --commit "$W/c2.json" --secret "$W/s2.json" --candidate "$JUDGE_CID" \
  --candidate-family qwen2 --key-dir "$W/key" --out "$W/r-same.json"
# Another family is accepted and verifies.
"$B" judge reveal --commit "$W/c2.json" --secret "$W/s2.json" --candidate bafybeigiabaqa67ds4i4e443kygc7jjj4kn2iclk45jfjnbpebohqziz3y \
  --candidate-family llama3 --key-dir "$W/key" --out "$W/r2.json" >/dev/null
"$B" judge verify "$W/c2.json" "$W/r2.json" >/dev/null && echo "other-family reveal verifies"
# A reveal does not open another commit; a secret for another commit is refused; require-PQ refuses Ed25519-only.
expect_fail wrong_commit "$B" judge verify "$FIRST" "$W/r2.json"
expect_fail secret_for_another_commit "$B" judge reveal --commit "$FIRST" --secret "$W/s2.json" --calibration --key-dir "$W/key" --out "$W/r3.json"
expect_fail pq_required "$B" judge verify "$W/c2.json" "$W/r2.json" --require-pq
# A tampered grade in the reveal breaks its signature.
python3 -I - "$W/r2.json" "$W/r-bad.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["score"] = 1 if d["score"] != 1 else 10
open(sys.argv[2], "w").write(json.dumps(d, sort_keys=True, separators=(",", ":")))
PY
expect_fail bad_signature "$B" judge verify "$W/c2.json" "$W/r-bad.json"
python3 -I - "$W/calibration.json" "$W/cal/summary.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))["calibration"]; s = json.load(open(sys.argv[2]))
print(f"judge graded {s['graded']}/{s['items']} (no grade {s['no_grade']}); calibration n={c['n']} "
      f"mae={c['mae_micro']/1e6:.3f} exact={c['exact_permille']/10:.1f}% within1={c['within_one_permille']/10:.1f}% "
      f"pass={c['pass']}")
assert c["n"] == s["graded"] and c["n"] >= 1
PY
echo "NBS-13 judge gate: PASS"
