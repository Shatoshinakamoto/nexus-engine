# 2026-12-08_045228Z_fourth-mode-caps_03ca40c — Fourth mode CAP evidence: all TEST_FILES (III-V deep grids)

- **Date (UTC) / duration:** 2026-12-08T04:52:28Z / 1152.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 03ca40cd29fc1b6b189a72493a427b485852053a / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every fourth-mode CAP test file except fourth_mode_ix_x_real (needs real model weights not in the cloud container); adds Domain III-V deep rows CAP-3861..6860 (15 engines x 8 copies x 24 columns; column 16 GPU stays open) and CAP-200.

## How it was run

bash script running cargo test per file, single-threaded, CARGO_INCREMENTAL=0, line-table debug info

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1305, failed 0, skipped 0 (tests); exit code 0; duration 1152.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_045228Z_fourth-mode-caps_03ca40c`
