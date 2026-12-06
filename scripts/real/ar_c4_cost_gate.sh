#!/usr/bin/env bash
# AR-C4 cost gate check (Arena ch.37: packed loading pays only when C/B + U/D < U/B, i.e. B < D x (1 - ratio)).
# Measures this host's uncached sequential read speed B (dd with O_DIRECT, so the page cache cannot help) and the
# NXWP in-memory decode speed D and ratio (nexus-weightpack bench), then prints whether the gate passes.
# Usage: scripts/real/ar_c4_cost_gate.sh FILE [THREADS]
# Security: read-only on FILE; no network; dd writes only to /dev/null; quoted variables; set -euo pipefail.
set -euo pipefail
f="$1"
threads="${2:-4}"
for i in 1 2 3; do
  # SECURITY/accuracy: iflag=direct bypasses the page cache so B is the real device speed.
  dd if="$f" of=/dev/null bs=16M iflag=direct 2>&1 | tail -1
done
target/release/nexus-weightpack bench "$f" --threads "$threads" --repeat 3
