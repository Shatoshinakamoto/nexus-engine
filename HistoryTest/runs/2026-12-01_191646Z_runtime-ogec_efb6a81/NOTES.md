# Notes for 2026-12-01_191646Z_runtime-ogec_efb6a81

## 2026-12-01 19:24 UTC

Baseline for OGEC-5: same 20 onsets and seed as 191527Z, but the cancel flag is not installed on the engine, so it stops only when the chunk callback is refused (the behaviour before OGEC-5). Engine freed after the detection: median 1103 ms, p95 1629 ms, max 1757 ms. Silence for the listener is the same (median 100 ms), because the queue drop does not depend on the engine.
