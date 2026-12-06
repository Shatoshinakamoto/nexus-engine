# Notes for 2026-12-06_214614Z_runtime-cpu-kernels_1b28e76

## 2026-12-06 22:05 UTC

Analysis: greedy tokens identical across 0, 1 and rows on all 5 models. Cloud (4 vCPU, alternated rounds, median of 3) decode tok/s 0 / 1 (8 blocks) / rows: Granite 9.44 / 10.56 / 12.01; Phi-4-mini 4.23 / 4.78 / 6.87; Qwen2.5 0.5B 29.9 / 33.0 / 37.0; Qwen3.5 0.8B 17.5 / 20.2 / 21.7; SmolLM2 97.5 / 96.3 / 113.0. On this VM 8 rows is fastest; 8 blocks is in between. The PC (Ryzen 5900X, run 2026-12-06_210000Z_runtime-latency_ffa8190-2) found rows slower than 0, so the two machines disagree. Default set to 1 (8 blocks, in-order reads) pending a PC run of all three settings; the per-machine pick is a candidate for the Auto profile (RTM-2).
