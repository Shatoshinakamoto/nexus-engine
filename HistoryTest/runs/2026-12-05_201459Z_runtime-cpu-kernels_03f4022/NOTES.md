# Notes for 2026-12-05_201459Z_runtime-cpu-kernels_03f4022

## 2026-12-05 20:35 UTC

Analysis: exact (new default) produced the same greedy tokens as classic on all 6 models (required; harness exits 1 otherwise). Decode speedup vs classic, median of 2: exact 1.03-1.25x on Q8_0 models and 4.1x on the F16 model; fast 1.49-1.69x with identical greedy tokens on all 6 models over 64 tokens (not bit-identical by construction); int8 1.66-1.95x, greedy tokens differ on 4 of 6 models. Batched pass over B prompt tokens on Qwen2.5 0.5B: classic B=8 227 ms, B=32 629 ms; exact 126 / 360 ms (1.8x / 1.75x faster, same tokens); fast 113 / 251 ms. With exact, a batch of 8 now costs 1.63x one step (was 2.98x classic in this run). Machine idle during the run (an earlier attempt was stopped and not recorded because a compile ran alongside it).
