# 2026-12-01_002031Z_auto-tune_953dbaa — Per-model auto-tuning: tuner and passive integration

- **Date (UTC) / duration:** 2026-12-01T00:20:31Z / 177.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 953dbaa2 / claude/project-thread-ys5ujq
- **Area / components under test:** auto-tune (unit test)
- **Machine:** cloud container

## What was tested and why

auto_tune unit tests (finds the best rate, norm-cap bound as measured on DeepSeek, divergence ceiling, interrupted runs, tampered profile clamped, size priors and determinism) and passive_train tests incl. 10 auto-tuned runs on the toy MLP; passive_server and passive CLI tests

## How it was run

cargo test --release -p nexus-runtime --lib auto_tune passive_ -- --nocapture; --test passive_server

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 177.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `953dbaa2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_002031Z_auto-tune_953dbaa`
