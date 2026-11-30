# 2026-11-30_094913Z_nxz-fuzz_f65845d — NT-13 fuzz_nxz 120 s

- **Date (UTC) / duration:** 2026-11-30T09:49:13Z / 388.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f65845d / claude/project-thread-ys5ujq
- **Area / components under test:** nxz-fuzz (scan test)
- **Machine:** cloud container

## What was tested and why

libFuzzer + ASan on the .nxz decoder and the pack/unpack lossless round trip

## How it was run

cargo +nightly fuzz run fuzz_nxz -O --debug-assertions -s address -- -max_total_time=120 -rss_limit_mb=2048

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 388.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `f65845d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_094913Z_nxz-fuzz_f65845d`
