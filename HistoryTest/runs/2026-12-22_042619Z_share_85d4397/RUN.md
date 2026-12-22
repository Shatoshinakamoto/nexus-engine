# 2026-12-22_042619Z_share_85d4397 — CSH-10 desktop Community card + local search routes

- **Date (UTC) / duration:** 2026-12-22T04:26:19Z / 3.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 85d43975c97e0e13669e081ecafeb94a64f93c4b / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

Community card helpers and bridge paths (search/manifest/list encoding), runtime local index listing + search + README detail in the community lab, desktop core parity with new actions

## How it was run

bash csh10_check.sh (also full claude-ui npm test 622/0 and claude-rust-core lib 644/0 before commit)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 3.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/csh10_check.sh from the repo root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/csh10_check.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_042619Z_share_85d4397`
