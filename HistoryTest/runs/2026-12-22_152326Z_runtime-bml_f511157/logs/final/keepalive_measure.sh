#!/usr/bin/env bash
# Throwaway: measure keep-alives on the three streamed chat routes. measure.sh BINARY PORT LINES
set -uo pipefail
BIN="$1"; PORT="$2"; LINES_="$3"
"$BIN" serve --models-dir <work>/models --host 127.0.0.1 --port "$PORT" > "<work>/serve_$PORT.log" 2>&1 &
pid=$!
for _ in $(seq 60); do curl -sf "http://127.0.0.1:$PORT/api/tags" > /dev/null && break; sleep 0.5; done
for a in anthropic-messages responses; do
  curl -s -X POST "http://127.0.0.1:$PORT/v1/nexus/dialects" -H 'Content-Type: application/json' -d "{\"adapter\":\"$a\",\"enable\":true}" | cut -c1-120; echo
done
for r in ${ROUTES:-/v1/chat/completions /v1/messages /v1/responses}; do python3 -I <work>/sse_timing.py "$PORT" "$r" "$LINES_"; done
kill "$pid"; wait "$pid" 2>/dev/null
