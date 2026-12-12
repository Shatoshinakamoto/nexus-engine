# 2026-12-12_231114Z_nti102-split-fit_8f51951 — NTI-102 gate: runtime fit of real Qwen2.5-7B split set equals sum of shards (header prefixes as sparse files)

- **Date (UTC) / duration:** 2026-12-12T23:11:14Z / 219.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8f51951504c7ce2d1ce4dcc6f8031f4656c8095e / not recorded
- **Area / components under test:** nti102-split-fit (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 219.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `8f51951504c7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_231114Z_nti102-split-fit_8f51951`
