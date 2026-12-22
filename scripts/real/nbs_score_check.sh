#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_score_check.sh
# Purpose: local gate for network benchmark scoring rows NBS-1 (registry + signed result record), NBS-3 (scorer)
#          and NBS-20 (signed import record): fmt, clippy, unit tests, then a real end-to-end CLI run: two provider
#          keys sign results (one with a hybrid Ed25519 + ML-DSA-65 signature), an importer signs a vendor number
#          and a community claim, a tampered record is refused, and `score` must give N2 for reproduced runs, a
#          discrepancy flag for the vendor number, no score for the claim, and identical output on a re-run;
#          then NBS-25: `block` renders the escaped Markdown results block and fills it between README markers.
# Usage: run from the repository root: bash scripts/real/nbs_score_check.sh. Exit 0 = pass.
# Security: CWE-345/347 (tampered records refused, I3 never scored, network beats vendor), CWE-732 (key files
#          0600), determinism (NIST AU-10: same inputs, same report). Temp files in mktemp, removed on exit;
#          set -euo pipefail; no network access.
# =============================================================================
set -euo pipefail
cargo fmt -p nexus-bench -- --check
cargo clippy -p nexus-bench --all-targets -- -D warnings
cargo test -p nexus-bench
cargo build -q -p nexus-bench
B=target/debug/nexus-bench; W=$(mktemp -d); [ -n "${NBS_KEEP:-}" ] && echo "$W"; trap 'rm -rf "$W"' EXIT
CID=bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq
mkdir -p "$W/in" "$W/rec"

# result BENCH VALUE_MICRO N  -> unsigned result JSON on stdout
result() {
  printf '{"format":"nexus-bench-result-v1","model_cid":"%s","model_name":"Gate model","benchmark":"%s",' "$CID" "$1"
  printf '"benchmark_version":"1","data_sha256":"%s","config":{"shots":0,"chain_of_thought":false,"tools":false,' "$(printf 'ab%.0s' $(seq 32))"
  printf '"thinking":"off","temperature_milli":0,"seed":0,"harness":"nexus-lcb","harness_version":"1"},'
  printf '"value_micro":%s,"n_items":%s,"hardware":"cpu-avx2-16g","created_at":"2026-12-21T09:00:00Z"}\n' "$2" "$3"
}
i=0
for row in mmlu-pro:700000 gpqa-diamond:550000 bbeh:400000 aime:500000 livecodebench:450000 bfcl:600000 ifeval:850000 ruler:700000; do
  i=$((i + 1)); b=${row%%:*}; v=${row##*:}
  result "$b" "$v" 500 > "$W/in/a$i.json"
  $B sign-result "$W/in/a$i.json" --key-dir "$W/keyA" --out "$W/rec/a$i.json" --pq >/dev/null
  if [ "$i" -le 4 ]; then   # a second provider reproduces the first four (within tolerance)
    result "$b" "$((v + 4000))" 500 > "$W/in/b$i.json"
    $B sign-result "$W/in/b$i.json" --key-dir "$W/keyB" --out "$W/rec/b$i.json" >/dev/null
  fi
done
test "$(stat -c %a "$W/keyA/bench-ed25519.pk8")" = 600

# import TIER VALUE_MICRO -> unsigned import JSON (vendor number for gpqa-diamond)
import() {
  printf '{"format":"nexus-bench-import-v1","model_id":"gate/model","model_cid":"%s","source_benchmark":"GPQA Diamond",' "$CID"
  printf '"benchmark":"gpqa-diamond","benchmark_version":"unstated","value_micro":%s,' "$2"
  printf '"source":{"url":"https://example.org/card","publisher":"Gate vendor","title":"Gate card","published":"2026-12-01",'
  printf '"retrieved_at":"2026-12-21T09:00:00Z","sha256":"%s","locator":"Table 1","licence":"quote-with-citation"},' "$(printf 'cd%.0s' $(seq 32))"
  printf '"tier":"%s","created_at":"2026-12-21T09:00:00Z"}\n' "$1"
}
import I2 800000 > "$W/in/v.json"; $B sign-import "$W/in/v.json" --key-dir "$W/keyI" --out "$W/rec/v.json" >/dev/null
import I3 990000 > "$W/in/c.json"; $B sign-import "$W/in/c.json" --key-dir "$W/keyI" --out "$W/rec/c.json" >/dev/null
$B cite "$W/rec/v.json" > "$W/cite.txt"  # a file: `grep -q` would close a pipe while the tool still writes
grep -q 'Gate vendor, "Gate card", published 2026-12-01, retrieved 2026-12-21' "$W/cite.txt"
$B verify "$W/rec" --require-pq >/dev/null 2>&1 && { echo "--require-pq accepted Ed25519-only records"; exit 1; }
$B verify "$W/rec" >/dev/null

# A tampered copy is refused and never scored.
sed 's/700000/990000/' "$W/rec/a1.json" > "$W/rec/z-tampered.json"
$B score "$W/rec" --rounds 200 > "$W/score1.json"
$B score "$W/rec" --rounds 200 > "$W/score2.json"
cmp -s "$W/score1.json" "$W/score2.json" || { echo "score is not deterministic"; exit 1; }
$B score "$W/rec" --view network --rounds 0 > "$W/net.json"
python3 -I - "$W/score1.json" "$W/net.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); n = json.load(open(sys.argv[2]))
assert [r["file"].endswith("z-tampered.json") and r["error"] == "bad_signature" for r in s["refused"]] == [True], s["refused"]
(r,) = s["reports"]
by = {b["benchmark"]: b for b in r["benchmarks"]}
assert len(by) == 8, by.keys()
assert by["mmlu-pro"]["provenance"] == "N2" and by["bfcl"]["provenance"] == "N1"
g = by["gpqa-diamond"]
assert g["provenance"] == "N2" and len(g["differs_from"]) == 1 and "Gate vendor" in g["differs_from"][0], g
assert g["not_counted"] == 3, g          # one more network run, the vendor number and the community claim
t = {x["signature"]: x for x in r["types"]}["t2t"]
assert not t["provisional"] and t["ci_low"] <= t["score"] <= t["ci_high"], t
assert r["universal"] is not None and r["imported_milli"] == 0, r
assert any(x["code"] == "version_differs" for x in s["notes"]), s["notes"]
(nr,) = n["reports"]
assert nr["universal"] == r["universal"], (nr["universal"], r["universal"])
print(f"t2t {t['score']} [{t['ci_low']}, {t['ci_high']}] coverage {t['coverage_milli']/10:.1f} %; "
      f"U {r['universal']} {r['universal_ci']}; peak {r['peak']}; Q {r['quality_milli']} B {r['breadth_milli']}")
PY
echo "CLI end-to-end: PASS"

# NBS-25: the Markdown "Benchmark results" block, printed and filled between README markers.
M=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["reports"][0]["model"])' "$W/score1.json")
$B block "$W/rec" --model "$M" --rounds 200 > "$W/block.md"
grep -q '^## Benchmark results (NEXUS network)' "$W/block.md"
grep -q '^\*\*NEXUS Universal Score: [0-9]' "$W/block.md"
grep -q "Verified (network)\|Verified \\\\(network" "$W/block.md" || { cat "$W/block.md"; echo "block lacks network badge"; exit 1; }
printf '# Gate model\n\nIntro <b>kept</b>.\n\n<!-- nexus-bench:start -->\nold\n<!-- nexus-bench:end -->\n\nTail.\n' > "$W/README.md"
$B block "$W/rec" --model "$M" --rounds 200 --readme "$W/README.md" --out "$W/README.out.md" >/dev/null
grep -q '^Tail\.$' "$W/README.out.md" && grep -q 'Intro <b>kept</b>' "$W/README.out.md"
! grep -q '^old$' "$W/README.out.md" || { echo "old block not replaced"; exit 1; }
$B block "$W/rec" --model "$M" --readme "$W/README.md" --out "$W/README.out.md" >/dev/null 2>&1 && { echo "block overwrote an existing file"; exit 1; }
printf 'no markers\n' > "$W/plain.md"
$B block "$W/rec" --model "$M" --readme "$W/plain.md" --out "$W/plain.out.md" >/dev/null 2>&1 && { echo "block accepted a README without markers"; exit 1; }
$B block "$W/rec" --model "name:nobody" >/dev/null 2>&1 && { echo "block accepted an unknown model"; exit 1; }
echo "Markdown block: PASS"
