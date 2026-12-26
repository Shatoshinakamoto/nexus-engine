# 2026-12-26_212432Z_media-tools_d31b180 — Runtime and P2P profile tests with the media switch

- **Date (UTC) / duration:** 2026-12-26T21:24:32Z / 184.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** d31b180c94f32e112e9305ae1902f0b70153a0a6 / claude/project-thread-teq3go
- **Area / components under test:** media-tools (unit test)
- **Machine:** cloud container

## What was tested and why

The --p2p-media routes, the rule for flows in the profile, the profile's route matching, and that nothing else of the library changed

## How it was run

cargo test of the nexus-runtime library, the network-code audit, the runtime's P2P profile test and the profile crate; debug build, no real models

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1858, failed 0, skipped 13 (tests); exit code 0; duration 184.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d31b180c94f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_212432Z_media-tools_d31b180`
