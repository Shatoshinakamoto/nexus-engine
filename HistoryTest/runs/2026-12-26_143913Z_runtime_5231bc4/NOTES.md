# Notes for 2026-12-26_143913Z_runtime_5231bc4

## 2026-12-26 14:50 UTC

2026-12-26: the 5 failures come from free disk space below the runtime's 16 GiB floor (disk-floor), not from the code. The same two programs passed with more free space and no code change: 2026-12-26_144942Z_runtime_5231bc4.
