# Notes for 2026-12-01_221048Z_runtime-ogec_f6a7b3b

## 2026-12-01 22:48 UTC

OGEC-1b final measurement (examples/ogec_decode_bench via tests/real/runtime/ogec_decode_measure.py), 3 photos at 512 and 768 px, 4 vCPU. Decode memory = peak RSS during decode minus RSS after load. candle full: 1461-1478 MB (512) / 3260-3290 MB (768), 28.3-29.0 s / 60.9-63.1 s. NEXUS banded (native): 657 MB / 1352-1353 MB, 31.8-32.6 s / 67.0-71.6 s, PSNR vs full infinite (identical). Plain 32-cell tiles overlap 8: 458-473 MB, 25.5-29.9 dB, 65-112 s. Tiles + d32 statistics: 292-353 MB, 21.8-30.3 dB. Verdict pass: banded decode adopted as SD-Turbo default; plan section 9.10.
