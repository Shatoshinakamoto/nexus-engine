# Notes for 2026-12-05_143229Z_runtime-ogec_70d2fcb

## 2026-12-05 15:10 UTC

First OGEC-9 run (8 frames, 512 px, min refine box 256, SD-Turbo 2 steps strength 0.5). Per-frame: 0.015 fps, 66 s/frame. Loop: static and pan 0.117 fps (7.7x; nothing refined after the keyframe), action 0.039 fps (2.7x; 34% of pixels refined). Visual review found two loop defects: (1) pan: content entering at the right edge was smeared (warp repeats the edge pixel, error stayed under threshold); (2) action: the box was refined from a mix of stylised and raw pixels, giving junk around the moving object, and steadiness 19.6 dB vs per-frame 21.6 dB. Fixed in the next run (edge share marks a patch changed; boxes are refined from the source). Per-frame numbers here remain valid.
