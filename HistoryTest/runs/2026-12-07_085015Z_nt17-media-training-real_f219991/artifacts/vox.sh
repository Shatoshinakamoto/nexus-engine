#!/usr/bin/env bash
# NT-17 c real check: Voxtral Mini 3B learns code words for two tones (decoder-only LoRA on audio rows).
set -uo pipefail
D=/tmp/claude-0/-home-user/d76cff8f-6b3d-55e9-8f29-d1cfb4aaf7bc/scratchpad/media
B=$D/nr-bin
M=/root/.cache/nexus-real-models/voxtral-mini-3b-gguf/Voxtral-Mini-3B-2507-Q4_K_M.gguf
cd "$D"
export NEXUS_GROWTH_MIN_FREE_GIB=1
Q="What is the code word for this sound?"
for t in test-low test-high; do echo "== base $t"; timeout 1800 $B run $M --audio $t.wav --prompt "$Q" --temp 0 --max-tokens 12 2>/dev/null | tail -1; done
rm -f vox-tones.nxu vox-tones.nxr
echo "== train"; timeout 7000 $B train-lora $M --data tones.jsonl --out vox-tones.nxu --receipt vox-tones.nxr --key ../vis/k.pk8 --steps 12 --batch 2 --rank 8 --lr 5e-4 2>&1 | tail -4
for t in test-low test-high; do echo "== adapted $t"; timeout 1800 $B run $M --audio $t.wav --prompt "$Q" --adapter vox-tones.nxu --temp 0 --max-tokens 12 2>/dev/null | tail -1; done
echo "== adapted, speech clip (should not be a tone word or should still work)"; timeout 1800 $B run $M --audio ../vis/audio/jfk.wav --prompt "Transcribe this audio." --adapter vox-tones.nxu --temp 0 --max-tokens 24 2>/dev/null | tail -1
echo DONE
