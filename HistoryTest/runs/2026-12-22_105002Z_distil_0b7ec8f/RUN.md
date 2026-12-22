# 2026-12-22_105002Z_distil_0b7ec8f — distillation checks on the second merge of main (0b7ec8f5): lock file, format, lint, 53 tests, training tests in a relea

- **Date (UTC) / duration:** 2026-12-22T10:50:02Z / 451.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0b7ec8f5e21b14a56b0b234867881bad1afc1cf6 / PR-526
- **Area / components under test:** distil (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 451.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0b7ec8f5e21b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_105002Z_distil_0b7ec8f`
