# Notes for 2026-12-07_032857Z_runtime-cpu-kernels_fbda864

## 2026-12-07 03:38 UTC

Analysis: nexus-fit --kernel-pick picked rows 3 of 3 times on this VM (median ms per 64 MiB matvec, 0 / 1 / rows: about 3.9 / 2.7 / 1.9), matching the real-model ranking from run 2026-12-06_214614Z. Real decode tok/s 1 / rows / auto: Phi-4-mini 5.64 / 6.19 / 6.20, Qwen2.5 0.5B 29.5 / 35.9 / 34.2, SmolLM2 95.8 / 104.7 / 97.0; greedy tokens identical in every setting. auto tracks rows on the two larger models; the SmolLM2 gap is within that model's known run-to-run drift (13 % seen on the PC). The pick line goes to the runtime's stderr, which the harness does not keep, so the per-run pick is inferred from the three kernel-pick runs. Calibration runs once per process on the first exact Q8_0 matvec and is counted in time to first token, not decode.
