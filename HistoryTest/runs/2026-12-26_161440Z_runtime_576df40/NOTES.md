# Notes for 2026-12-26_161440Z_runtime_576df40

## 2026-12-26 16:18 UTC

Two tests of runtime_integration failed because less than 16 GiB of disk space was free (the floor of the growth limits). The same code passed all 65 tests of that program with 17 GiB free: run 2026-12-26_161547Z_runtime_576df40.
