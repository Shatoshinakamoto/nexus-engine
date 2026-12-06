#!/usr/bin/env bash
# OGEC-9b model-free proxy matrix: 3 clips x 5 loop settings, 16 frames, 512 px, min box 256.
set -euo pipefail
B=target/release/examples/ogec_video_loop
D=${OGEC_CLIPS:?set OGEC_CLIPS to the folder with static16.rgb pan16.rgb action16.rgb}
export OGEC_VIDEO_MIN_BOX=256
for c in static16 pan16 action16; do
  for cfg in "ogec9:1:0:0:0" "outlier:0.01:0:0:0" "outlier+settle(shipped):0.01:2:0:0" "+memory:0.01:2:1:0" "+painted:0.01:2:0:1"; do
    IFS=: read -r name o st m pa <<<"$cfg"
    printf '%s %s ' "$c" "$name"
    OGEC_VIDEO_OUTLIER=$o OGEC_VIDEO_SETTLE=$st OGEC_VIDEO_MEMORY=$m OGEC_VIDEO_PAINTED=$pa "$B" proxy - "$D/$c.rgb" 512 512 16 1 0.5 /dev/null -- x | tail -1
  done
done
