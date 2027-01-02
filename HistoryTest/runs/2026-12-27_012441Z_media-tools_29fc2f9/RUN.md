# 2026-12-27_012441Z_media-tools_29fc2f9 — Media tools on the first joint merge

- **Date (UTC) / duration:** 2026-12-27T01:24:41Z / 256.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 29fc2f91b4453fb1b262023ac8ec265b735146f6 / claude/project-thread-teq3go
- **Area / components under test:** media-tools (unit test)
- **Machine:** cloud container

## What was tested and why

The runtime library, the network-code audit, the profile, media studio, licence gate, media plan and node route tests after merging the first joint merge

## How it was run

cargo test, debug build, no real models

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1965, failed 5, skipped 14 (tests); exit code 101; duration 256.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `29fc2f91b445` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_012441Z_media-tools_29fc2f9`
