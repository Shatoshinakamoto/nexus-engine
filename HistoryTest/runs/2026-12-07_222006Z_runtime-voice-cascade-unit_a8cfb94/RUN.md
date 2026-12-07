# 2026-12-07_222006Z_runtime-voice-cascade-unit_a8cfb94 — UNX-RUN-07 cascade executor unit tests (default voice 'default')

- **Date (UTC) / duration:** 2026-12-07T22:20:06Z / 166.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a8cfb94003acba6efe31428941ca37a6649d4a72 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-voice-cascade-unit (unit test)
- **Machine:** cloud container

## What was tested and why

voice_cascade_run and api_surface unit tests after the default-voice change

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 166.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a8cfb94003ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_222006Z_runtime-voice-cascade-unit_a8cfb94`
