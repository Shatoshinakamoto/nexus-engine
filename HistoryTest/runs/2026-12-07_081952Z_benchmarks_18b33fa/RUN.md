# 2026-12-07_081952Z_benchmarks_18b33fa — BENCH-4 standard metrics file: Rust + Python writers, harness wiring, archive reader

- **Date (UTC) / duration:** 2026-12-07T08:19:52Z / 49.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 18b33fac70a678fe7c26ec2ef8b0216ca4014d88 (plus uncommitted changes) / not recorded
- **Area / components under test:** benchmarks (unit test)
- **Machine:** cloud container

## What was tested and why

bench_metrics.rs (rows checked, capped, never overwritten, slice-run rows), scripts/bench_metrics.py twin, serve_bench/cube_bench (NEXUS_BENCH_METRICS), slice-run --metrics-out, benchmark-native.py --metrics-out, sweep_bench.py metrics.json, bench_archive reading the standard file

## How it was run

cargo test -p nexus-ollama --lib; cargo build examples + CLI; python3 -I scripts/test_bench_archive.py; python smoke of both Python writers through the archive reader

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 0 (tests); exit code 0; duration 49.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `18b33fac70a6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/bench4_smoke.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_081952Z_benchmarks_18b33fa`
