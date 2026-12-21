# 2026-12-21_100554Z_share_dda38bb — CSH-PC-2 follow-up unit tests (magic-byte GGUF, missing-layer reasons)

- **Date (UTC) / duration:** 2026-12-21T10:05:54Z / 8.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dda38bb0b6ae4b45b1130e419238e3e719c4e629 / not recorded
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-share unit tests incl. new magic/reason tests, clippy, fmt

## How it was run

cloud cargo

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 56, failed 0, skipped 0 (tests); exit code 0; duration 8.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dda38bb0b6ae` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_100554Z_share_dda38bb`
