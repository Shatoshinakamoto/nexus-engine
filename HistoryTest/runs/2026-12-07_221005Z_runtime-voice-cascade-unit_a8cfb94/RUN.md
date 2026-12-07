# 2026-12-07_221005Z_runtime-voice-cascade-unit_a8cfb94 — UNX-RUN-07 cascade executor + API surface unit tests

- **Date (UTC) / duration:** 2026-12-07T22:10:05Z / 30.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a8cfb94003acba6efe31428941ca37a6649d4a72 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-voice-cascade-unit (unit test)
- **Machine:** cloud container

## What was tested and why

voice_cascade_run (hostile fields, defaults) and api_surface route table tests after adding POST /v1/nexus/voice/cascade/run

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 30.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `a8cfb94003ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_221005Z_runtime-voice-cascade-unit_a8cfb94`
