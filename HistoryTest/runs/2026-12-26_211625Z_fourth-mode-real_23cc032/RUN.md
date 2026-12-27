# 2026-12-26_211625Z_fourth-mode-real_23cc032 — Real-model tests of nexus-runtime

- **Date (UTC) / duration:** 2026-12-26T21:16:25Z / 726.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 23cc0321c94f27817fcf5f1312ed43e83cbe7e67 / not recorded
- **Area / components under test:** fourth-mode-real (unit test)
- **Machine:** cloud container

## What was tested and why

The five tests with pinned public models, as in ci.yml, with the changed database crates.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 726.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `23cc0321c94f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_211625Z_fourth-mode-real_23cc032`
