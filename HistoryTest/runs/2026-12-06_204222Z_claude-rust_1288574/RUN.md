# 2026-12-06_204222Z_claude-rust_1288574 — Core tests with dictation (DEV-29): voice bridge, WAV checks, raw HTTP bodies

- **Date (UTC) / duration:** 2026-12-06T20:42:22Z / 5.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1288574aa2c7df5de1ab58c5152a363208b63c9c (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude_rust_core lib + integration tests after adding voice.arm/voice.transcribe and raw request bodies

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 240, failed 0, skipped 0 (tests); exit code 0; duration 5.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1288574aa2c7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_204222Z_claude-rust_1288574`
