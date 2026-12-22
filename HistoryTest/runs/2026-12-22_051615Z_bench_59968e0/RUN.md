# 2026-12-22_051615Z_bench_59968e0 — NBS-21 model-index: nexus-bench fmt, clippy, unit tests

- **Date (UTC) / duration:** 2026-12-22T05:16:15Z / 7.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 59968e0231282678fa8706ecad240eaab3a4ccd7 / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

cargo fmt --check, clippy -D warnings, cargo test -p nexus-bench (new huggingface_card_model_index test)

## How it was run

cargo

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 57, failed 0, skipped 0 (tests); exit code 0; duration 7.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `59968e023128` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_051615Z_bench_59968e0`
