# 2026-12-26_185351Z_e2e_0f35106 — End-to-end tiers 3 and 4, root npm tests

- **Date (UTC) / duration:** 2026-12-26T18:53:51Z / 32.1 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 0f35106d4ff73aec85017bacc99904022618e4ee (plus uncommitted changes) / not recorded
- **Area / components under test:** e2e (other test)
- **Machine:** cloud container

## What was tested and why

Cross-feature and real-world checks, and the root JavaScript tests

## How it was run

run_e2e.py and npm test side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 32.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0f35106d4ff7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_185351Z_e2e_0f35106`
