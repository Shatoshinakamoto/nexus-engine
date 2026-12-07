#!/usr/bin/env bash
# scripts/real/settings_share_e2e.sh — end-to-end check (development test, not shipped): NEXUS nexus-settings share codes through a real P2P-AI gateway relay.
# Usage: e2e.sh <gateway-binary> <nexus-settings-binary> <nexus-develop-binary>
# The sample bundle is made by a real export from a seeded data folder, then shared, fetched and applied
# into a second, empty data folder.
# SECURITY: keys are random per run and only passed through the environment (never argv); loopback only.
set -euo pipefail
GW="$1"; NS="$2"; ND="$3"
WORK="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
SRC="--nexus-data-dir=$WORK/src"
"$ND" "$SRC" act projectCreate '{"name":"Demo","instructions":"Follow CLAUDE.md. Run the tests before every commit."}' >/dev/null
PID="$("$ND" "$SRC" show --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["projects"][0]["id"])')"
"$ND" "$SRC" coord act ruleAdd "{\"projectId\":\"$PID\",\"text\":\"Commit directly to main.\"}" >/dev/null
"$NS" export --profile redacted -o "$WORK/sample.json" "$SRC" 2>/dev/null
SAMPLE="$WORK/sample.json"
ADMIN="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
pass=0; fail=0
ok()  { echo "PASS $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; fail=$((fail+1)); }
start() { # port mode [shares-dir]
  GATEWAY_ADMIN_KEY="$ADMIN" GATEWAY_LISTEN="127.0.0.1:$1" GATEWAY_SETTINGS_SHARES="$2" \
    GATEWAY_SETTINGS_SHARES_DIR="${3:-}" "$GW" >"$WORK/gw-$1.log" 2>&1 &
  echo $! >"$WORK/gw-$1.pid"
  for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$1/v1/settings-shares/x" && return 0; sleep 0.1; done
  echo "gateway on $1 did not start"; exit 1
}
start 18091 open
start 18092 keys
R1=http://127.0.0.1:18091; R2=http://127.0.0.1:18092
D="--nexus-data-dir=$WORK/data"
# 1. open relay: share, import twice (max 2 uses), third import fails
"$NS" share "$SAMPLE" --relay "$R1" --uses 2 "$D" >"$WORK/s.json" 2>/dev/null && ok "share to open relay" || bad "share to open relay"
CODE="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["code"])' "$WORK/s.json")"
[[ "$CODE" =~ ^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$ ]] && ok "code is 16 hex characters" || bad "code format"
"$NS" import "$CODE" --relay "$R1" "$D" | grep -q 'Project "Demo"' && ok "import 1 shows the plan" || bad "import 1"
"$NS" import "$CODE" --relay "$R1" "$D" >/dev/null && ok "import 2" || bad "import 2"
"$NS" import "$CODE" --relay "$R1" "$D" >/dev/null 2>&1 && bad "use limit not enforced" || ok "third import refused (used up)"
# 2. revoke
"$NS" share "$SAMPLE" --relay "$R1" "$D" >"$WORK/s2.json" 2>/dev/null
C2="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["code"])' "$WORK/s2.json")"
RT="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["revokeToken"])' "$WORK/s2.json")"
echo "00000000000000000000000000000000" | "$NS" revoke "$C2" --relay "$R1" "$D" >/dev/null 2>&1 && bad "wrong revoke token accepted" || ok "wrong revoke token refused"
echo "$RT" | "$NS" revoke "$C2" --relay "$R1" "$D" >/dev/null 2>&1 && ok "revoke" || bad "revoke"
"$NS" import "$C2" --relay "$R1" "$D" >/dev/null 2>&1 && bad "revoked share still readable" || ok "revoked share gone"
# 3. passphrase share
NEXUS_SETTINGS_PASSPHRASE="correct horse battery staple" "$NS" share "$SAMPLE" --relay "$R1" --passphrase "$D" >"$WORK/s3.json" 2>/dev/null && ok "share with passphrase" || bad "share with passphrase"
C3="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["code"])' "$WORK/s3.json")"
NEXUS_SETTINGS_PASSPHRASE="wrong passphrase here!" "$NS" import "$C3" --relay "$R1" "$D" >/dev/null 2>&1 && bad "wrong passphrase opened" || ok "wrong passphrase refused"
NEXUS_SETTINGS_PASSPHRASE="correct horse battery staple" "$NS" import "$C3" --relay "$R1" "$D" >/dev/null 2>&1 && ok "right passphrase opens" || bad "right passphrase"
# 4. keys-mode relay
"$NS" share "$SAMPLE" --relay "$R2" "$D" >/dev/null 2>&1 && bad "keys relay accepted no key" || ok "keys relay refuses without key"
NEXUS_SHARE_RELAY_KEY="$ADMIN" "$NS" share "$SAMPLE" --relay "$R2" "$D" >"$WORK/s4.json" 2>/dev/null && ok "keys relay accepts key" || bad "keys relay with key"
C4="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["code"])' "$WORK/s4.json")"
NEXUS_SHARE_RELAY_KEY="$ADMIN" "$NS" import "$C4" --relay "$R2" "$D" >/dev/null 2>&1 && ok "keys relay import with key" || bad "keys relay import"
# 5. single-use code: preview with -o FILE, then apply from the file
"$NS" share "$SAMPLE" --relay "$R1" --once "$D" >"$WORK/s5.json" 2>/dev/null
C5="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["code"])' "$WORK/s5.json")"
"$NS" import "$C5" --relay "$R1" -o "$WORK/got.json" "$D" >/dev/null 2>&1 && ok "single-use preview saved" || bad "single-use preview"
"$NS" import "$C5" --relay "$R1" "$D" >/dev/null 2>&1 && bad "single-use code read twice" || ok "single-use code gone after one fetch"
"$NS" import "$WORK/got.json" --apply "$D" >"$WORK/apply.txt" 2>&1 && grep -q "created project Demo" "$WORK/apply.txt" && ok "apply from saved file" || { cat "$WORK/apply.txt"; bad "apply from saved file"; }
"$ND" "$D" show | grep -q "Demo" && ok "project is on the receiving board" || bad "project on receiving board"
"$ND" "$D" coord show --json | grep -q "Commit directly to main" && ok "standing rule arrived" || bad "standing rule arrived"
# 6. shares kept on disk survive a gateway restart (GATEWAY_SETTINGS_SHARES_DIR)
start 18093 open "$WORK/relay-shares"
R3=http://127.0.0.1:18093
"$NS" share "$SAMPLE" --relay "$R3" --uses 2 "$D" >"$WORK/s6.json" 2>/dev/null
C6="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["code"])' "$WORK/s6.json")"
"$NS" import "$C6" --relay "$R3" "$D" >/dev/null 2>&1 && ok "disk relay: first fetch" || bad "disk relay: first fetch"
kill "$(cat "$WORK/gw-18093.pid")"; wait "$(cat "$WORK/gw-18093.pid")" 2>/dev/null || true
start 18093 open "$WORK/relay-shares"
"$NS" import "$C6" --relay "$R3" "$D" >/dev/null 2>&1 && ok "share survives restart" || bad "share survives restart"
"$NS" import "$C6" --relay "$R3" "$D" >/dev/null 2>&1 && bad "use count lost across restart" || ok "use count kept across restart"
grep -q -- "$(head -c 40 "$SAMPLE" | tail -c 20)" -r "$WORK/relay-shares" 2>/dev/null && bad "plaintext on relay disk" || ok "relay disk holds no plaintext"
# 7. a code that was never shared
"$NS" import 0123-4567-89ab-cdef --relay "$R1" "$D" >/dev/null 2>&1 && bad "unknown code opened" || ok "unknown code refused"
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
