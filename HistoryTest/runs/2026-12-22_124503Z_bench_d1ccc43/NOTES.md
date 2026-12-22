# Notes for 2026-12-22_124503Z_bench_d1ccc43

## 2026-12-22 12:45 UTC

Precision: the recorder did not set NEXUS_BENCH_BIN (its --env option only writes the line in environment.md). The script therefore ran 'cargo build -q -p nexus-bench' itself (nothing to rebuild) and used its default path target/debug/nexus-bench, which is the same binary, built from this commit.
