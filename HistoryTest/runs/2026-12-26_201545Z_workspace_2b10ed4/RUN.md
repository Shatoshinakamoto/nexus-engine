# 2026-12-26_201545Z_workspace_2b10ed4 — cargo test --workspace, all packages but nexus-runtime

- **Date (UTC) / duration:** 2026-12-26T20:15:45Z / not recorded
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 2b10ed4d0030b0796bb2a355c2f74e2c89fbc74f / claude/project-thread-1v2ag8
- **Area / components under test:** workspace (unit test)
- **Machine:** cloud container

## What was tested and why

The step cargo test --workspace of ci.yml on the code of PR 595, run in parts because the test programs do not fit on this disk together. This part: every package but nexus-runtime.

## How it was run

Debug build, the five skips of ci.yml, MariaDB 11.4.14 (checked by its SHA-256), Postgres 16 and Chromium as ci.yml sets them. The test programs of a part are deleted after it.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2600, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

ws-tests.sh rest (kept under artifacts)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ws-tests.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ws-rest.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_201545Z_workspace_2b10ed4`
