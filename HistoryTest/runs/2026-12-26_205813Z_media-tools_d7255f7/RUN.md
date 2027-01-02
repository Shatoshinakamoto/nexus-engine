# 2026-12-26_205813Z_media-tools_d7255f7 — Runtime library and route tests with the media tools

- **Date (UTC) / duration:** 2026-12-26T20:58:13Z / 207.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** d7255f776fe603b98b85ea8b9f86806909c869ad / claude/project-thread-teq3go
- **Area / components under test:** media-tools (unit test)
- **Machine:** cloud container

## What was tested and why

The new media tools, flows, consents and marks, and that nothing else of nexus-runtime changed

## How it was run

cargo test of the nexus-runtime library and the network-code audit (the only test that failed in the run before), debug build, no real models

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1833, failed 0, skipped 13 (tests); exit code 0; duration 207.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d7255f776fe6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_205813Z_media-tools_d7255f7`
