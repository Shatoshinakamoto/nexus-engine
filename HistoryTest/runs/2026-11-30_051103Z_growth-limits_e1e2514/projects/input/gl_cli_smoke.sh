#!/usr/bin/env bash
# CLI smoke test for `nexus-runtime growth-limits` and the grow flags (growth limits, 2026-11-30).
# Uses a throw-away policy file in a mktemp folder; never touches the user's own policy.
set -euo pipefail
BIN="${1:?path to nexus-runtime}"
D="$(mktemp -d)"; trap 'rm -rf "$D"' EXIT
F="$D/growth-limits.json"
echo "== show defaults (missing file)"; "$BIN" growth-limits --file "$F"
echo "== set caps"; "$BIN" growth-limits --file "$F" --set-max-params-b 600 --set-max-storage-gib 400 --set-min-free-gib 10
echo "== file contents"; cat "$F"
grep -q '"max_parameters": 600000000000' "$F"
grep -q '"max_storage_bytes": 429496729600' "$F"
echo "== env override is shown as effective"; NEXUS_GROWTH_MAX_PARAMS_B=120 "$BIN" growth-limits --file "$F" | grep -q '"max_parameters": 120000000000'
echo "== clear the parameter cap with 0"; "$BIN" growth-limits --file "$F" --set-max-params-b 0 | grep -q '"max_parameters": null'
echo "== out-of-range values are refused"
if "$BIN" growth-limits --file "$F" --set-max-storage-gib=-5 2>"$D/e1"; then echo "FAIL: negative accepted"; exit 1; fi; cat "$D/e1"
if NEXUS_GROWTH_MAX_PARAMS_B=abc "$BIN" growth-limits --file "$F" 2>"$D/e2"; then echo "FAIL: bad env accepted"; exit 1; fi; cat "$D/e2"
echo "== broken file blocks grow before reading the plan (fail closed)"
echo '{"max_parameters": 5, "typo": 1}' > "$F"
echo '{}' > "$D/plan.json"
if "$BIN" grow --plan "$D/plan.json" --out "$D/x.gguf" --growth-limits "$F" 2>"$D/e3"; then echo "FAIL: grow ran"; exit 1; fi; cat "$D/e3"
grep -q "growth limits file is not valid" "$D/e3"
echo "== reset repairs it"; "$BIN" growth-limits --file "$F" --reset | grep -q '"min_free_disk_bytes": 10737418240'
echo "== a symlinked policy is refused"
ln -s "$F" "$D/link.json"
if "$BIN" growth-limits --file "$D/link.json" 2>"$D/e4"; then echo "FAIL: link accepted"; exit 1; fi; cat "$D/e4"
echo "ALL CHECKS PASSED (9 checks)"
