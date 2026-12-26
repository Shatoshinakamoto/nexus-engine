# 2026-12-26_204106Z_media-tools_4b9fc7d — Runtime library and route tests with the media tools

- **Date (UTC) / duration:** 2026-12-26T20:41:06Z / 202.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 4b9fc7d6c2598e28ea20210210c8eec0af4bcf88 / claude/project-thread-teq3go
- **Area / components under test:** media-tools (unit test)
- **Machine:** cloud container

## What was tested and why

The new media tools, flows, consents and marks, and that nothing else of nexus-runtime changed

## How it was run

cargo test of the nexus-runtime library and five integration test files, debug build, no real models

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1917, failed 1, skipped 16 (tests); exit code 101; duration 202.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `4b9fc7d6c259` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_204106Z_media-tools_4b9fc7d`
