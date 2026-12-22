# Notes for 2026-12-22_155948Z_bench_c8d56c6

## 2026-12-22 16:00 UTC

All tests of both crates pass, format and clippy are clean, and 8 of the 10 static scans pass. The two others (T1-F20-05, T2-F20-05) stop with 'nexus-proxy not found', because this checkout has no built proxy; they test the proxy, which this change does not touch.
