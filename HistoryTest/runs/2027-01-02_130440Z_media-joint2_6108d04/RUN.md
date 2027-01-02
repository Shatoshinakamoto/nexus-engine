# 2027-01-02_130440Z_media-joint2_6108d04 — Runtime library, media and P2P tests on the second joint base

- **Date (UTC) / duration:** 2027-01-02T13:04:40Z / 265.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6108d0415e07c7e21fd51745b1353d00451b4995 / claude/project-thread-teq3go
- **Area / components under test:** media-joint2 (unit test)
- **Machine:** cloud container

## What was tested and why

Media tools branch merged with the second joint engine base f120f2e74

## How it was run

cargo test -p nexus-runtime --lib and the media, LTX and P2P test files, then nexus-p2p-profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 265.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `6108d0415e07` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_130440Z_media-joint2_6108d04`
