# 2026-12-26_133757Z_front-matter-nti153-unit_47763ac — front-matter-nti153-unit

- **Date (UTC) / duration:** 2026-12-26T13:37:57Z / 213.1 s
- **Requested by / task or thread:** NTI-153
- **Commit / branch / PR:** 47763acd394f97215213bb8e3e858ed546c056e9 / not recorded
- **Area / components under test:** front-matter-nti153-unit (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the front-matter rules after joining the two NTI-153 rule sets, and the test that text for the local model never leaves the computer.

## How it was run

Debug build, 4 cloud cores.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 62, failed 0, skipped 0 (tests); exit code 0; duration 213.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the command.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133757Z_front-matter-nti153-unit_47763ac`
