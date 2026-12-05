#!/usr/bin/env bash
# MCP transcript check for nexus-develop (DEV-6): a throwaway data folder, five JSON-RPC requests, expected answers.
set -euo pipefail
bin="$1"
data="$(mktemp -d)"
trap 'rm -rf "$data"' EXIT
# The CLI acts as the model actor too; creating a project is allowed for it.
pj="$("$bin" --nexus-data-dir="$data" act projectCreate '{"name":"Demo"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["value"]["id"])')"
out="$(printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"develop_act","arguments":{"action":"itemAdd","payload":{"projectId":"'"$pj"'","title":"Write the CLI agent loop","kind":"todo"}}}}' \
 '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"develop_act","arguments":{"action":"routingSet","payload":{"mode":"single"}}}}' \
 'not json' \
 | "$bin" --nexus-data-dir="$data" mcp)"
echo "$out"
pass=0; fail=0
check(){ if grep -q -- "$2" <<<"$out"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
check initialize '"protocolVersion":"2025-06-18"'
check tools-list '"develop_read"'
check item-add 'Write the CLI agent loop'
check routing-refused 'Only the person can do that.'
check parse-error '"code":-32700'
"$bin" --nexus-data-dir="$data" show | grep -q "Write the CLI agent loop" && { echo "PASS show"; pass=$((pass+1)); } || { echo "FAIL show"; fail=$((fail+1)); }
echo "passed $pass failed $fail"
[ "$fail" -eq 0 ]
