# Notes for 2026-12-22_103701Z_runtime-bml_afa8463

## 2026-12-22 10:37 UTC

Correction: the passed count is 49, not 69 (kv 21, prefix 22 - two lib filters that may overlap -, batched_mla_moe 6, bml3 2, lc40 1, mla_kv_compressed 4, mla_native 4, mpx_linger 4, nxdb32 3, swa_reclaim 2 add up to 69 results, see tests.log).

## 2026-12-22 10:37 UTC

The correction above is itself wrong: the recorded passed count of 69 is right (21+22+6+2+1+4+4+4+3+2). Real correction: over all three rounds in kernel_speed.log, int8c took 0.77-0.97x of the f32 time up to 4096 tokens (RUN.md says 0.83-0.95x in most rounds) and 0.44-0.79x at 16384.
