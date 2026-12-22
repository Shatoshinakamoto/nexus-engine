# 2026-12-22_104458Z_distil_f327219 — training tests 200 times side by side, release build, after the ledger lock fix (f327219d)

- **Date (UTC) / duration:** 2026-12-22T10:44:58Z / 213.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f327219de1961a83074e565a38d755ba9207a226 / PR-526
- **Area / components under test:** distil (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 213.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f327219de196` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_104458Z_distil_f327219`
