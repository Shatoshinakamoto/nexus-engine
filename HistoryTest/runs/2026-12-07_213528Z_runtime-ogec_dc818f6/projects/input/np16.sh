set -euo pipefail
R=/home/user/ogecdata/src; O=/home/user/ogecdata/np16; M=/home/user/ogecmodels; B=target/release/examples/ogec_video_loop
P="an oil painting, thick brush strokes, vivid colours"
python3 -I tests/real/runtime/ogec_video_measure.py --backend numpy --bench $B --sd $M/sd-turbo --bg $R/bee.jpg --pan $R/astronaut.jpg --obj $R/cat.png --frames 16 --side 512 --clips action --modes loop --min-box 256 --out $O/loop_banded
NEXUS_SD_DECODE=tiny python3 -I tests/real/runtime/ogec_video_measure.py --backend numpy --bench $B --sd $M/sd-turbo --bg $R/bee.jpg --pan $R/astronaut.jpg --obj $R/cat.png --frames 16 --side 512 --clips action --modes loop --min-box 256 --out $O/loop_tiny
python3 -I tests/real/runtime/_ogec_clips.py bg $R/bee.jpg 512 $O/bg.rgb
$B perframe $M/sd-turbo $O/bg.rgb 512 512 1 2 0.5 $O/bg_paint.rgb -- "$P" | tail -1
python3 -I tests/real/runtime/ogec_video_trail.py --backend numpy --frames 16 --bg $R/bee.jpg --obj $R/cat.png --ref $O/bg_paint.rgb --video banded=$O/loop_banded/action_loop.rgb --video tiny=$O/loop_tiny/action_loop.rgb
