# 2026-12-07_220732Z_runtime-residency_e24cdee — RTM-9 residency budget: planner unit tests + server cache integration tests

- **Date (UTC) / duration:** 2026-12-07T22:07:32Z / 171.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e24cdeece4bf53de5b14958af86a18ffc0e03025 / not recorded
- **Area / components under test:** runtime-residency (integration test)
- **Machine:** cloud container

## What was tested and why

LRU idle unload, pins, in-use never unloaded (refusal instead), models that fit alternate with no reload; AR-01 singleflight tests still pass

## How it was run

cargo test --release -p nexus-runtime --lib residency; --test residency_budget --test load_singleflight

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 171.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e24cdeece4bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_220732Z_runtime-residency_e24cdee`
