# 2026-12-26_151006Z_roadmap_e23da89 — Roadmap check list with folded rows

- **Date (UTC) / duration:** 2026-12-26T15:10:06Z / 7.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e23da8925a6571a6886049d2ef903b957ecd69c5 / not recorded
- **Area / components under test:** roadmap (unit test)
- **Machine:** cloud container

## What was tested and why

The generator folds the checked rows of long documents; open rows stay listed and --check still sees every change

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 7.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e23da8925a65` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_151006Z_roadmap_e23da89`
