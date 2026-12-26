#!/usr/bin/env bash
# =============================================================================
# NEXUS example script: inject.sh
# Purpose: Start a streamed answer that is open for injection, read the session id from the
#          first NDJSON line, inject a message 3 seconds later, and print the whole stream.
# Usage:   ./inject.sh [MODEL] ["message to inject"]
#          MODEL defaults to the first model the runtime lists. NEXUS_BASE overrides the address
#          (default http://127.0.0.1:11436; loopback only).
# Exit codes: 0 done; 1 runtime refused or unreachable; 2 bad NEXUS_BASE; any other: the answer broke off later, and
#          this is the exit code of curl (28: the time limit was reached).
# Trust boundary: talks only to a loopback runtime; output is printed as received.
# Security controls:
#   - set -euo pipefail; every variable quoted (STIG / CLAUDE.md bash rules).
#   - NEXUS_BASE must match a loopback allow-list pattern (CWE-918).
#   - curl --noproxy '*': a web proxy set on this computer (http_proxy) is not used, so the text never goes through it (CWE-200).
#   - The session id is checked against ^[0-9a-f]{32}$ before it is put in a URL (CWE-20).
#   - Temporary file from mktemp, removed on exit (CWE-377).
#   - Bounded waits: curl --max-time on every request (CWE-400).
# Dependencies: bash, curl, grep, sed (standard tools).
# =============================================================================
set -euo pipefail

BASE="${NEXUS_BASE:-http://127.0.0.1:11436}"
# SECURITY: loopback only (CWE-918).
if ! [[ "$BASE" =~ ^http://(127\.0\.0\.1|localhost):[0-9]{1,5}$ ]]; then
  echo "inject.sh: NEXUS_BASE must be http://127.0.0.1:<port> or http://localhost:<port>" >&2
  exit 2
fi

MODEL="${1:-}"
if [[ -z "$MODEL" ]]; then
  MODEL="$(curl -fsS --noproxy '*' --max-time 15 "$BASE/v1/models" | grep -o '"id":"[^"]*"' | head -n1 | sed 's/"id":"\(.*\)"/\1/')"
fi
MESSAGE="${2:-Stop counting. Say DONE.}"

OUT="$(mktemp)"
trap 'rm -f "$OUT"' EXIT

# Build the JSON bodies with printf %s and escape the two characters JSON needs for this simple case.
esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
BODY=$(printf '{"model":"%s","stream":true,"nexus_inject":true,"options":{"num_predict":160,"temperature":0},"messages":[{"role":"user","content":"Count slowly from 1 to 60, one number per line."}]}' "$(esc "$MODEL")")

# 1) Start the stream in the background, writing lines to the temp file as they arrive (-N: no buffering).
# SECURITY: --noproxy keeps the request on this computer (CWE-200).
curl -fsS -N --noproxy '*' --max-time 300 "$BASE/api/chat" -H 'Content-Type: application/json' -d "$BODY" > "$OUT" &
STREAM_PID=$!

# 2) Wait for the first line and take the session id from it.
SID=""
for _ in $(seq 1 600); do
  SID="$(grep -o '"nexus_session":"[0-9a-f]*"' "$OUT" 2>/dev/null | head -n1 | sed 's/.*:"\(.*\)"/\1/' || true)"
  [[ -n "$SID" ]] && break
  # The request has ended and sent nothing (a wrong model name, for example): do not wait the full minute.
  kill -0 "$STREAM_PID" 2>/dev/null || [[ -s "$OUT" ]] || break
  sleep 0.1
done
# SECURITY: exact id format before use in a URL (CWE-20).
if ! [[ "$SID" =~ ^[0-9a-f]{32}$ ]]; then
  echo "inject.sh: no session id received (is the model loaded and the runtime running?)" >&2
  wait "$STREAM_PID" || true
  exit 1
fi
echo "session: $SID" >&2

# 3) Inject after 3 seconds, while the model is still writing.
sleep 3
echo "inject: $(curl -sS --noproxy '*' --max-time 15 "$BASE/v1/nexus/sessions/$SID/inject" -H 'Content-Type: application/json' -d "{\"content\":\"$(esc "$MESSAGE")\"}")" >&2

# 4) Wait for the stream to end and print it.
wait "$STREAM_PID"
cat "$OUT"
