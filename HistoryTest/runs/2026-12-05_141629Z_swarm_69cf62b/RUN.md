# 2026-12-05_141629Z_swarm_69cf62b — SWM-13 PC: real public STUN probe

- **Date (UTC) / duration:** 2026-12-05T14:16:29Z / 11.5 s
- **Requested by / task or thread:** SWM-13 PC half
- **Commit / branch / PR:** 69cf62b97e27db2475f83985fb6aa43e739793d4 / not recorded
- **Area / components under test:** swarm (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

stun_probe example against public STUN servers; prints only the port of the reflexive address.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 11.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_141629Z_swarm_69cf62b`
