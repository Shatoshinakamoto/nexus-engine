#!/usr/bin/env bash
# One process per picture: the cells for the Sana-Sprint law. Pauses my own cargo job for the seconds to mean something.
set -uo pipefail
B=/home/user/nexus-engine/target/release/examples/sana_sprint_probe
M=/home/user/ltxmodels/sana-sprint-0.6b
O=/tmp/ltx-build/sana-ev/plan-cells.jsonl
: > "$O"
while read -r w h s p r; do
  "$B" paint "$M" "$w" "$h" "$s" 7 "$p" "$r" >> "$O" 2>> /tmp/ltx-build/sana-ev/plan-cells.err || echo "failed $w $h" >> /tmp/ltx-build/sana-ev/plan-cells.err
done <<'C'
256 256 2 0 2
384 384 2 1 2
512 512 2 2 2
640 640 2 3 2
768 768 2 0 2
896 896 2 1 2
1024 1024 2 2 2
512 1024 1 3 2
1024 768 4 0 1
320 704 2 1 2
C
echo done >> /tmp/ltx-build/sana-ev/plan-cells.err
