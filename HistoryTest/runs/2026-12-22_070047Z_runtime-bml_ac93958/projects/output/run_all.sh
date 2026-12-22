#!/usr/bin/env bash
# Throwaway BML-1 LCB smoke runner: serve one config, gen greedy, eval, record peak RSS.
set -euo pipefail
cd /home/user/lcb-runs/bml
BIN=/home/user/nexus-engine/target/release/nexus-runtime
LCB=/home/user/nexus-engine/scripts/lcb/nexus_lcb.py
P=/home/user/lcb-data/smoke.jsonl
run() { # name model envs...
  local name="$1" model="$2"; shift 2
  echo "== $name $(date -u +%H:%M:%S)"
  env "$@" "$BIN" serve --models-dir models --port 11577 >"$name.serve.log" 2>&1 &
  local pid=$!
  for i in $(seq 1 60); do curl -sf http://127.0.0.1:11577/api/tags >/dev/null && break; sleep 1; done
  python3 -I "$LCB" gen --problems "$P" --out "$name.samples.jsonl" --endpoint http://127.0.0.1:11577 \
     --model "$model" --temperature 0 --max-tokens 768 --request-timeout 1800 2>"$name.gen.err" || echo "gen failed $name"
  grep -E "VmHWM|VmRSS" /proc/$pid/status >"$name.rss.txt" || true
  kill -INT "$pid" || true; wait "$pid" || true
  python3 -I "$LCB" eval --problems "$P" --samples "$name.samples.jsonl" --out "$name.results.jsonl" 2>"$name.eval.err" || true
  python3 -I "$LCB" score --results "$name.results.jsonl" >"$name.score.json" 2>&1 || true
  echo "== done $name $(date -u +%H:%M:%S)"
}
run iq3_q8     Qwen2.5-Coder-1.5B-Instruct-IQ3_XS
run iq3_native Qwen2.5-Coder-1.5B-Instruct-IQ3_XS NEXUS_LOWBIT_NATIVE=1 NEXUS_KQUANT_NATIVE=1
run q2k_q8     Qwen2.5-Coder-1.5B-Instruct-Q2_K
run q2k_native Qwen2.5-Coder-1.5B-Instruct-Q2_K NEXUS_LOWBIT_NATIVE=1 NEXUS_KQUANT_NATIVE=1
echo ALLDONE
