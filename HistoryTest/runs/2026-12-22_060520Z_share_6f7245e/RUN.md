# 2026-12-22_060520Z_share_6f7245e — CSH-25 signed votes and works-with reports: unit, clippy, fmt, CLI flow

- **Date (UTC) / duration:** 2026-12-22T06:05:20Z / 9.3 s
- **Requested by / task or thread:** Plan decentralized community sharing hub (CSH-25)
- **Commit / branch / PR:** 6f7245ed8e8c1158215421fd123747a61331af92 / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-share vote.rs (sign, verify, tally with Wilson bound, publisher excluded) and the vote/votes CLI; nexus share passthrough.

## How it was run

bash /tmp/csh25-run.sh from the repo root (script text in command.txt).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 66, failed 0, skipped 0 (tests); exit code 0; duration 9.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the script from the repo root on this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_060520Z_share_6f7245e`
