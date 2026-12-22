# 2026-12-22_054629Z_bench_b1af6f6 — nexus-bench and nexus-share unit tests after NBS-25

- **Date (UTC) / duration:** 2026-12-22T05:46:29Z / 9.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b1af6f6bc47fd2345e96ad135a225071b964814b (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

hfexport, versus_base, preview anti-spoof and the rest of both crates

## How it was run

cargo test -p nexus-bench -p nexus-share

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 119, failed 0, skipped 0 (tests); exit code 0; duration 9.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b1af6f6bc47f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_054629Z_bench_b1af6f6`
