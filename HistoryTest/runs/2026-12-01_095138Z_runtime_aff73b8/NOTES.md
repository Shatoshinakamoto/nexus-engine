# Notes for 2026-12-01_095138Z_runtime_aff73b8

## 2026-12-01 09:59 UTC

All 4 failures (native_backends training-job tests) were the growth-limit free-space guard: 12.41 GiB free, 4 GiB + 10 GiB kept free required, after the SD 2.1-base download. Not caused by this change. After freeing 5.2 GB of build output, native_backends passed at the same commit: 2026-12-01_095628Z_runtime_aff73b8 (18 passed).
