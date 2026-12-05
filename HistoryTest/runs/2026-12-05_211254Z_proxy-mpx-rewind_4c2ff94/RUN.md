# 2026-12-05_211254Z_proxy-mpx-rewind_4c2ff94 — MPX-11 proxy relay of rewind and branch

- **Date (UTC) / duration:** 2026-12-05T21:12:54Z / 4.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4c2ff94f / not recorded
- **Area / components under test:** proxy-mpx-rewind (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy library tests including rewind/branch relay

## How it was run

cargo test -p nexus-proxy --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 69, failed 0, skipped 0 (tests); exit code 0; duration 4.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4c2ff94f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_211254Z_proxy-mpx-rewind_4c2ff94`
