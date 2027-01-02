# 2027-01-02_134655Z_claude-rust_6897a1a — Desktop job on the corrected joint base

- **Date (UTC) / duration:** 2027-01-02T13:46:55Z / 40.4 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 6897a1a64ccc02482ac8eca6cd6ee750b18c2346 / not recorded
- **Area / components under test:** claude-rust (other test)
- **Machine:** cloud container

## What was tested and why

The NEXUS Desktop tests job of ci.yml

## How it was run

desk.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 51, failed 0, skipped 0 (tests); exit code 101; duration 40.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `6897a1a64ccc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_134655Z_claude-rust_6897a1a`
