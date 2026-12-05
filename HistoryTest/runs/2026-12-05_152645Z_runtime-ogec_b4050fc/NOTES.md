# Notes for 2026-12-05_152645Z_runtime-ogec_b4050fc

## 2026-12-05 15:35 UTC

Third OGEC-9 loop run (zero-motion bias), the shipped version. Static 0.115 fps (7.7x per-frame 0.015), nothing refined after the keyframe. Pan 0.035 fps (2.3x), 38% of pixels refined, steadiness 29.7 dB vs per-frame 19.6 dB; small colour seams where entering content is refined at the right edge. Action 0.039 fps (2.6x), 34% refined, steadiness 20.4 dB vs per-frame 21.6 dB, a visible trail of dragged object pixels behind the moving cat. Verdict partial: speed claim holds; moving objects need occlusion handling (OGEC-9b).
