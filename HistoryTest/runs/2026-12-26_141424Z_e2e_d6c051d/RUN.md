# 2026-12-26_141424Z_e2e_d6c051d — End-to-end tiers 1 to 4 with audits for any project

- **Date (UTC) / duration:** 2026-12-26T14:14:24Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d6c051d046372e8986081203d6dfa44a5af2db33 / claude/project-thread-8ifzon
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

The whole engine suite after the audit and router work.

## How it was run

Release builds, tests/e2e/run_e2e.py --tier 1..4 side by side; also python -m unittest discover -s tests.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Tiers 100, 100, 22 and 12 checks pass. Python: 341 run, 6 skipped, 0 fail.

passed 234, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d6c051d04637` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/t1.log`: log of the run
- `logs/t2.log`: log of the run
- `logs/t3.log`: log of the run
- `logs/t4.log`: log of the run
- `logs/ut.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141424Z_e2e_d6c051d`
