# 2027-01-02_131859Z_runtime_0b75477 — Clippy and changed-crate tests on the second joint base, second run

- **Date (UTC) / duration:** 2027-01-02T13:18:59Z / 1023.1 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 0b75477b1a1029ac17da810430d389ca28c9e345 / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

Workspace clippy; runtime, proxy, profile and router9 tests; network audit

## How it was run

rust.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 768, failed 0, skipped 15 (tests); exit code 1; duration 1023.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `0b75477b1a10` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_131859Z_runtime_0b75477`
