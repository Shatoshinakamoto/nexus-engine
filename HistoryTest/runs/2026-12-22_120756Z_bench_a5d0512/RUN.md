# 2026-12-22_120756Z_bench_a5d0512 — nexus-bench crate tests with the verdict and standing tally (NBS-33)

- **Date (UTC) / duration:** 2026-12-22T12:07:56Z / 10.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a5d0512806f3139c91fdbe6f8f09dc9aeed3dd32 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-bench tests after adding tally.rs: every peer's own verdict per result (unchecked, confirmed, rejected, disputed) and standing per key from signed jobs, claims and results. The 7 tally tests cover the gateway's NBS-18 cases for any number of re-runs, votes that must not count, an unadmitted producer, sharded jobs, missing item scores, the per-result vote cap and record order.

## How it was run

cargo test --locked -p nexus-bench in the cloud container (debug build, no GPU, no network). Uncommitted working tree on top of the named commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 107, failed 0, skipped 0 (tests); exit code 0; duration 10.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a5d0512806f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120756Z_bench_a5d0512`
