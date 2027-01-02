# Throwaway: start one server build, run the two turns, stop exactly that server.
set -eu
bin=$1; port=$2
"$bin" serve --models-dir /tmp/bml7/models --port "$port" > "/tmp/bml7/server-$port.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for i in $(seq 60); do curl -sf "http://127.0.0.1:$port/api/tags" >/dev/null && break; sleep 0.5; done
python3 -I /tmp/bml7/turns.py "$port" "$3"
