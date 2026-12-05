# Notes for 2026-12-05_151035Z_runtime-ogec_d4b3729

## 2026-12-05 15:26 UTC

Second OGEC-9 loop run (edge and refine-source fixes). Pan edge smear gone; pan 0.025 fps (1.7x per-frame) with steadiness 32.5 dB vs per-frame 19.6 dB. Static now refined 25% per frame: sensor noise moved edge blocks outward, so edge patches counted as entering content (0.054 fps). Action still shows a trail of dragged object pixels (steadiness 20.3 dB vs per-frame 21.6 dB). Next run adds a zero-motion bias.
