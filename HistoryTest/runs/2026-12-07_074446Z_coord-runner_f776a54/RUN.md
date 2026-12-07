# 2026-12-07_074446Z_coord-runner_f776a54 — CWF-14 runner: unit tests + scripted e2e

- **Date (UTC) / duration:** 2026-12-07T07:44:46Z / 2.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f776a54e6e6245deff27b94d935044f6b28ba7a9 / not recorded
- **Area / components under test:** coord-runner (e2e test)
- **Machine:** cloud container

## What was tested and why

Background runner wakes closed threads on mail; allow-list, model trust, no polling model calls

## How it was run

cargo test coord_runner (2) + scripts/coord_runner_e2e.py (7 checks, scripted model)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 2.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f776a54e6e62` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_074446Z_coord-runner_f776a54`
