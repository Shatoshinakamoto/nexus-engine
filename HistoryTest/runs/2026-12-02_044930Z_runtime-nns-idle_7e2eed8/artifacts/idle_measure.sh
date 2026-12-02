#!/usr/bin/env bash
# NNS-8 idle measurement: start the server with one model, load it with one request, then measure CPU per thread
# and RSS over an idle window. Usage: idle.sh <binary> <model.nexus> <max_sessions|0> <idle_seconds>
set -euo pipefail
BIN="$1"; MODEL="$2"; SESS="$3"; IDLE="$4"
D="$(mktemp -d -p "$(dirname "$MODEL")")"; trap 'kill "$PID" 2>/dev/null || true; rm -rf "$D"' EXIT
ln "$MODEL" "$D/m.nexus"  # hard link: the server refuses symlinks that leave models_dir
PORT=$((20000 + RANDOM % 20000))
ARGS=(serve --models-dir "$D" --port "$PORT")
[ "$SESS" != 0 ] && ARGS+=(--max-sessions "$SESS")
"$BIN" "${ARGS[@]}" > "$D/server.log" 2>&1 & PID=$!
for i in $(seq 1 120); do curl -sf "http://127.0.0.1:$PORT/api/tags" >/dev/null && break; sleep 0.5; done
curl -sf "http://127.0.0.1:$PORT/v1/chat/completions" -H 'content-type: application/json' \
  -d '{"model":"m","messages":[{"role":"user","content":"Say hi."}],"max_tokens":8,"temperature":0}' > /dev/null
sleep 2
# One line per thread: tid, name, utime+stime ticks. Deltas are taken per tid, so threads that end in the window
# (request workers) do not count as negative time.
snap() { for t in /proc/$PID/task/*; do f=($(sed 's/.*) //' "$t/stat")); echo "${t##*/} $(tr ' ' _ < "$t/comm") $((f[11]+f[12]))"; done | sort; }
A="$(snap)"; T0=$(date +%s.%N); sleep "$IDLE"; B="$(snap)"; T1=$(date +%s.%N)
RSS=$(awk '/VmRSS/{print $2}' /proc/$PID/status)
THREADS=$(ls /proc/$PID/task | wc -l)
DELTA="$(join <(echo "$A") <(echo "$B") | awk '{print $2, $5-$3}')"
TICKS=$(echo "$DELTA" | awk '{s+=$2} END{print s+0}')
echo "sessions=$SESS threads=$THREADS rss_kib=$RSS idle_s=$IDLE ticks=$TICKS cpu_pct=$(python3 -c "print(round($TICKS/100/($T1-$T0)*100,3))")"
echo "$DELTA" | awk '$2>0 {print "  busy thread", $1, $2, "ticks"}'
