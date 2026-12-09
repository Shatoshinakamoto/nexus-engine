# 2026-12-09_060933Z_fourth-mode-caps_f682c46 — Domain XIV batch 4 layer grid

- **Date (UTC) / duration:** 2026-12-09T06:09:33Z / 11.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f682c466783a011523aea8948ec1ed97b01301ee / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Quality layer loop over 64 grid endpoints incl. mesh consult and tombstone

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 11.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f682c466783a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_060933Z_fourth-mode-caps_f682c46`
