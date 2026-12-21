# 2026-12-21_085826Z_share_3d4441b — CSH-PC-1 follow-up: pack staging cleanup + pinned real-fit downloads

- **Date (UTC) / duration:** 2026-12-21T08:58:26Z / 18.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3d4441be785e93a9cf2b53d920bd514c6ab30e20 / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-share tests, clippy, both CLI gates after pack removes the unsigned staging copy; real-fit script syntax and no moving-branch URLs

## How it was run

cloud container, cargo test/clippy, gate scripts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 18.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3d4441be785e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_085826Z_share_3d4441b`
