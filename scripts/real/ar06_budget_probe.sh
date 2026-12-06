#!/usr/bin/env bash
# AR-06 budget probe: same 8-request shared-prefix batch under a tight and a loose KV budget, twice each.
set -euo pipefail
M="$1"
for kv in 8192 65536 8192 65536; do
  python3 scripts/real/ar06_budget_probe.py "$M" 8 "$kv"
done
