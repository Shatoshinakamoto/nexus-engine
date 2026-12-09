# 2026-12-09_063611Z_fourth-mode-caps_6ac3d12 — Domain XIV batch 8 error envelope

- **Date (UTC) / duration:** 2026-12-09T06:36:11Z / 14.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6ac3d12db84965d6becdae1b1ee85205d1ec8e20 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Quality 15 error envelope on runtime and proxy grid routes; layer tests re-run

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 14.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6ac3d12db849` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_063611Z_fourth-mode-caps_6ac3d12`
