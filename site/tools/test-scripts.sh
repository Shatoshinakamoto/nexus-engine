#!/usr/bin/env bash
# File: site/tools/test-scripts.sh
# Purpose: run the example scripts in site/examples/scripts against a real runtime on 127.0.0.1:11436 and check
#          their answers and their refusals of non-loopback addresses. Usage: bash site/tools/test-scripts.sh
# Exit codes: 0 all checks passed; 1 a check failed. Security: loopback only; test-only (not shipped).
# Test of the example scripts against a real runtime. Fails on the first unexpected result.
set -euo pipefail
cd site/examples/scripts
echo "== stream_chat.py: real answer"
python3 stream_chat.py --model qwen2.5-0.5b-instruct-q4_k_m --max-tokens 60 "Write a haiku about local AI."
echo "== stream_chat.py: non-loopback base refused (expect exit 2)"
set +e; python3 stream_chat.py --base http://example.com x; rc=$?; set -e
[[ $rc -eq 2 ]] || { echo "expected exit 2, got $rc"; exit 1; }
echo "== stream_chat.py: max-tokens out of range (expect exit 2)"
set +e; python3 stream_chat.py --max-tokens 0 x; rc=$?; set -e
[[ $rc -eq 2 ]] || { echo "expected exit 2, got $rc"; exit 1; }
echo "== inject.sh: real injection"
out="$(./inject.sh qwen2.5-0.5b-instruct-q4_k_m 2>&1)"
echo "$out"
grep -q '"queued_tokens"' <<<"$out" || { echo "no queued_tokens"; exit 1; }
grep -q '"nexus_injections_applied":\[[0-9]' <<<"$out" || { echo "injection not applied"; exit 1; }
echo "== inject.sh: non-loopback NEXUS_BASE refused (expect exit 2)"
set +e; NEXUS_BASE=http://example.com:80 ./inject.sh >/dev/null 2>&1; rc=$?; set -e
[[ $rc -eq 2 ]] || { echo "expected exit 2, got $rc"; exit 1; }
echo "ALL SCRIPT CHECKS PASSED"
