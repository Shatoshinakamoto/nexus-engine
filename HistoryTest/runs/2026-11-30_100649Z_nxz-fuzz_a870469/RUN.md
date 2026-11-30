# 2026-11-30_100649Z_nxz-fuzz_a870469 — NT-13 fuzz_nxz 120 s (after empty-input fix)

- **Date (UTC) / duration:** 2026-11-30T10:06:49Z / 530.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a870469 / claude/project-thread-ys5ujq
- **Area / components under test:** nxz-fuzz (scan test)
- **Machine:** cloud container

## What was tested and why

libFuzzer + ASan on the .nxz decoder and the lossless pack/unpack round trip; first replays the earlier crash input

## How it was run

cargo +nightly fuzz run fuzz_nxz -O --debug-assertions -s address -- -max_total_time=120 -rss_limit_mb=2048

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 530.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a870469` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_100649Z_nxz-fuzz_a870469`
