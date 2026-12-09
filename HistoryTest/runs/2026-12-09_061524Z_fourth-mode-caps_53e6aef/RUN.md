# 2026-12-09_061524Z_fourth-mode-caps_53e6aef — Domain XIV batch 5 layer grid

- **Date (UTC) / duration:** 2026-12-09T06:15:24Z / 11.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 53e6aef623325895847c9ac3e1bdd615ffd27f6d / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Quality layer loop over 66 grid endpoints incl. multi-teacher and export-legacy

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 11.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `53e6aef62332` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_061524Z_fourth-mode-caps_53e6aef`
