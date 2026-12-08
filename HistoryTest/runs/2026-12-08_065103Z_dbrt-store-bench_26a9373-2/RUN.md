# 2026-12-08_065103Z_dbrt-store-bench_26a9373-2 — dbrt store benchmark, 8x corpus

- **Date (UTC) / duration:** 2026-12-08T06:51:03Z / 0.2 s
- **Requested by / task or thread:** thread: Add .dbrt database model format to desktop (DBA-0)
- **Commit / branch / PR:** 26a93730 / not recorded
- **Area / components under test:** dbrt-store-bench (bench test)
- **Machine:** cloud container

## What was tested and why

Ten database engines as the .dbrt/catdb store on 20 Newsgroups passages (8x), modes full/route1/route2/gated: latency, RAM, disk, quality. Decides DBA-1..3 (owner rule: build only what benchmarks support).

## How it was run

python3 scripts/dbrt_store_bench.py prepare / all --work DIR --scale 8 / all --engines (all but postgres-pgvector). Cloud VM 4 vCPU, 15 GiB. Harness file identical to commit 26a93730.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Per-engine JSON in results/, table in the log; analysis in docs/research/dbrt-store-benchmark.md. No engine reported an error.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Install the packages listed in docs/commands/dbrt-store-bench.md into a venv, then run prepare and all as in How.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gate.json`: other evidence
- `artifacts/meta.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dbbench-x8-run.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/duckdb.json`: result file
- `results/results/lancedb.json`: result file
- `results/results/lmdb.json`: result file
- `results/results/mmap-extents.json`: result file
- `results/results/rocksdb.json`: result file
- `results/results/sqlite-fts5-partitioned.json`: result file
- `results/results/sqlite-fts5.json`: result file
- `results/results/sqlite-vec.json`: result file
- `results/results/tantivy.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_065103Z_dbrt-store-bench_26a9373-2`
