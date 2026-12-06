# Notes for 2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3

## 2026-12-06 20:48 UTC

Analysis: greedy tokens identical with the transposed hsum on and off on all 5 models (required). Median of 3, NEXUS_CPU_KERNELS=exact. Decode tok/s off -> on: Granite 4 1B 8.87 -> 11.38 (1.28x), Phi-4-mini 3.93 -> 5.80 (1.48x), Qwen2.5 0.5B 26.53 -> 36.79 (1.39x), Qwen3.5 0.8B 17.97 -> 21.87 (1.22x), SmolLM2 135M 109.5 -> 135.9 (1.24x). Prompt processing, 256-word prompt: 26.2 -> 21.2 s, 22.9 -> 18.7 s, 2.65 -> 2.05 s, 9.76 -> 8.11 s, 0.98 -> 0.77 s (1.19-1.30x). Absolute decode rates are higher than run 2026-12-05_201459Z because main now includes the latency thread's spin pool and attention kernel. The JSON (/tmp/hsum_ab.json) was not attached; the log holds every number.
