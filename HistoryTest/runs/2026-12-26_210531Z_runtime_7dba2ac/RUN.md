# 2026-12-26_210531Z_runtime_7dba2ac — Runtime tuner and request gate after UIX-17

- **Date (UTC) / duration:** 2026-12-26T21:05:31Z / 195.9 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 7dba2ac496db1d253b9089a5efdc443401e26fd2 / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

the tuner bandwidth fix and the route gate

## How it was run

cargo test, two test files and fmt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 0; duration 195.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7dba2ac496db` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_210531Z_runtime_7dba2ac`
