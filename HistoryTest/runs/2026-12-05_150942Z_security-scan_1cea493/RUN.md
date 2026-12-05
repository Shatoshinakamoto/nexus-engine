# 2026-12-05_150942Z_security-scan_1cea493 — pip-audit of the hash-locked weight-compiler set (AUD-NEX-03)

- **Date (UTC) / duration:** 2026-12-05T15:09:42Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1cea493321065f27d0835c6953c9dda9ef85f884 (plus uncommitted changes) / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

pip-audit on research/weight-compiler/requirements.lock.txt

## How it was run

pip-audit --require-hashes -r

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1cea49332106` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_150942Z_security-scan_1cea493`
