# 2026-12-07_073931Z_passive-max-steps_5ecfc13 — Steps-per-round cap for passive training (train_native + passive)

- **Date (UTC) / duration:** 2026-12-07T07:39:31Z / 1.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5ecfc13100198b33702a12253b663af00f8c5d67 (plus uncommitted changes) / not recorded
- **Area / components under test:** passive-max-steps (unit test)
- **Machine:** cloud container

## What was tested and why

TrainParams.max_steps caps fit and fit_dp; DP accountant counts steps taken; passive max_steps_per_run

## How it was run

cargo test --release -p nexus-runtime --lib passive (includes train_native via passive tests run separately)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5ecfc1310019` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073931Z_passive-max-steps_5ecfc13`
