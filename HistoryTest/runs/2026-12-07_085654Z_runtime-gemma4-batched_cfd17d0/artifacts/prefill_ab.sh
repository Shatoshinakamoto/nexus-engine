#!/usr/bin/env bash
# A/B of one sweep cycle (4 slices of real docs, 16 reply tokens) on Gemma 4 E2B: token-by-token prefill
# (NEXUS_BATCHED_FORWARD=0) vs batched prefill (default). Loopback only; the server is stopped after each mode.
set -euo pipefail
BIN="$1"; MODELS="$2"; FIXTURE="$3"; PORT=11498
for mode in token batched; do
  if [ "$mode" = token ]; then export NEXUS_BATCHED_FORWARD=0; else unset NEXUS_BATCHED_FORWARD; fi
  "$BIN" serve --models-dir "$MODELS" --host 127.0.0.1 --port "$PORT" >/dev/null 2>&1 &
  pid=$!
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$PORT/v1/models" >/dev/null && break; sleep 1; done
  python3 -I - "$PORT" "$FIXTURE" "$mode" <<'PY'
import json, sys, time, urllib.request
port, fixture, mode = sys.argv[1], sys.argv[2], sys.argv[3]
fx = json.load(open(fixture, encoding="utf-8"))
body = {"model": "gemma4-e2b", "question": fx["questions"][4]["q"], "text": fx["text"], "slice_chars": 1500,
        "options": {"mode": "until_answered", "order": "ranked", "slices_per_cycle": 4, "max_cycles": 1, "max_new_tokens": 16}}
for rep in range(2):  # rep 0 includes the model load; rep 1 is the steady-state number
    t0 = time.monotonic()
    r = json.loads(urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/v1/nexus/sweep/run",
        json.dumps(body).encode(), {"content-type": "application/json"}), timeout=3600).read())["report"]
    c = r["cycles"][0]
    print(json.dumps({"mode": mode, "rep": rep, "wall_s": round(time.monotonic() - t0, 2), "cycle_ms": round(c["ms"]),
                      "prompt_tokens": c["prompt_tokens"], "generated_tokens": c["generated_tokens"],
                      "outcome": c["outcome"], "answer": c.get("answer")}), flush=True)
PY
  kill "$pid"; wait "$pid" 2>/dev/null || true
done
