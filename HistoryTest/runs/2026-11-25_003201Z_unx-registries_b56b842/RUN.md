# 2026-11-25_003201Z_unx-registries_b56b842 — UNX P0 registry and specification tests after adding unx-capabilities.json

- **Date (UTC) / duration:** 2026-11-25T00:32:01Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b56b8420ed4b504c0ced0b4731a24320937d47e2 / not recorded
- **Area / components under test:** unx-registries (unit test)
- **Machine:** cloud container

## What was tested and why

tests/test_unx_p0_registries.py and tests/test_unx_p0_specifications.py, to confirm the new registry file does not break the P0 registry checks

## How it was run

python3 -I -m pytest -q on both files

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b56b8420ed4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_003201Z_unx-registries_b56b842`
