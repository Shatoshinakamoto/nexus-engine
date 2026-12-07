# Notes for 2026-12-07_082137Z_runtime-latency_f2a6568

## 2026-12-07 08:25 UTC

Exact figures from the log: turns 2-5 first-token time 7.4-9.0 s with the cache off, 0.44-0.56 s with it on (about 15x); same ids_fnv1a 557d7e7997138c65 in all five runs; with a 16 MiB cap the ~21 MB prefix is not cached (0 hits).
