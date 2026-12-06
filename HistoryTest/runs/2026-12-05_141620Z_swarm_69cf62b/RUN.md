# 2026-12-05_141620Z_swarm_69cf62b — SWM-13 PC: nexus-runtime swarm_routes (0 tests on Windows)

- **Date (UTC) / duration:** 2026-12-05T14:16:20Z / 0.7 s
- **Requested by / task or thread:** SWM-13 PC half
- **Commit / branch / PR:** 69cf62b97e27db2475f83985fb6aa43e739793d4 / not recorded
- **Area / components under test:** swarm (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

swarm_routes integration test on Windows.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

No failure: the file is #![cfg(unix)], so 0 tests run on Windows. Not a pass of the routes; needs a Linux run.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `69cf62b97e27` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_141620Z_swarm_69cf62b`
