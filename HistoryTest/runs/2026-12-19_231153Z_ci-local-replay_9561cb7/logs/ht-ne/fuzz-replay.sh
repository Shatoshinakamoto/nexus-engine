#!/usr/bin/env bash
# Local replay of the CI fuzz job exactly as CI runs it (one parallel build), with a memory/disk sampler.
set -uo pipefail
cd /home/user/nexus-engine/fuzz
export RUSTUP_TOOLCHAIN=nightly
( while true; do echo "$(date +%T) mem_used_mb=$(free -m | awk '/Mem:/{print $3}') disk_avail=$(df -h / | awk 'NR==2{print $4}') fuzz_target=$(du -sh target 2>/dev/null | cut -f1)"; sleep 30; done ) > /tmp/fuzz-mem.log &
S=$!
start=$(date +%s)
cargo fuzz build -O --debug-assertions -s address --codegen-units 16 2>&1 | grep -vE "^\s*(Compiling|warning|-->|\||[0-9]+ \||= )" | tail -20
echo "build rc=${PIPESTATUS[0]} in $(( $(date +%s)-start ))s"
kill $S
for t in $(ls fuzz_targets/fuzz_*.rs | xargs -n1 basename | sed 's/\.rs$//'); do
  echo "=== $t ==="; mkdir -p "artifacts/$t"
  cargo fuzz run -O --debug-assertions -s address --codegen-units 16 "$t" "corpus/$t" -- -max_total_time=20 -rss_limit_mb=2560 -timeout=10 -max_len=2097152 -artifact_prefix="artifacts/$t/" 2>&1 | grep -E "^Done|SUMMARY|ERROR|crash-|^error" | tail -3; echo "run $t rc=${PIPESTATUS[0]}"
done
echo "=== FUZZ DONE"
