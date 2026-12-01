#!/usr/bin/env bash
# =============================================================================
# File: benchmarks/cube_bench_report.sh
# Purpose: Rubik's Cube runtime benchmark matrix (RCR-14). Runs the served path (continuous batching, one batched
#          weight pass per tick) for 1/4/8/12 concurrent sessions with an injection and an undo per request, then
#          the slice-count axis (whole pass = 1 slice, stage-parallel pipeline with 2/4/8 slices) at 8 sessions, and
#          prints the slice count that was fastest on this machine ("auto-tune"). One JSON line per run.
#          Serving itself always uses the whole batched pass today; a best_slices above 1 means the stage-parallel
#          ring would pay off on this machine and model (the RCR-2 serving wiring), not a setting to switch on.
# Usage:   benchmarks/cube_bench_report.sh MODEL.nexus [TOKENS]
#          Build first: cargo build --release -p nexus-runtime --example serve_bench --example cube_bench
# Security: no network, no privileges; arguments are passed quoted to the benchmark binaries, which validate them
#          (CWE-20, CWE-78: no shell evaluation of inputs).
# =============================================================================
set -euo pipefail
M="$1"
T="${2:-64}"
SB=./target/release/examples/serve_bench
CB=./target/release/examples/cube_bench
for n in 1 4 8 12; do
  "$SB" "$M" "$n" "$T" 8
done
best_s=1
best_tps=0
for s in 1 2 4 8; do
  if [ "$s" -eq 1 ]; then
    line="$("$CB" "$M" whole 8 16 2>/dev/null)"
  else
    line="$(NEXUS_MATVEC_THREADS=1 "$CB" "$M" pipeline 8 16 "$s" 2>/dev/null)"
  fi
  echo "$line"
  tps="$(printf '%s' "$line" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tokens_per_second"])')"
  # SECURITY: numbers are compared by awk variables, never spliced into code (CWE-94).
  if awk -v a="$tps" -v b="$best_tps" 'BEGIN { exit !(a + 0 > b + 0) }'; then
    best_tps="$tps"
    best_s="$s"
  fi
done
echo "{\"auto_tune\":{\"sessions\":8,\"best_slices\":$best_s,\"tokens_per_second\":$best_tps}}"
