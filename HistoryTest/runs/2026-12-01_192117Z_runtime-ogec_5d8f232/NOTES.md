# Notes for 2026-12-01_192117Z_runtime-ogec_5d8f232

## 2026-12-01 19:24 UTC

Same as 191527Z plus a cancel check before each chunk's codec decode and before the final decode. Engine freed after the detection: median 446 ms, p95 1019 ms, max 1487 ms; within run-to-run noise of 191527Z on 4 shared vCPU (the decode already running when the cancel arrives still dominates). Speech start to silence median 100 ms, max 104 ms.
