# 2026-12-22_124111Z_desktop-rechecks-pc_5e7e037 — NXDB-51, PRC-27b and PRC-62b rechecks

- **Date (UTC) / duration:** 2026-12-22T12:41:11Z / not recorded
- **Requested by / task or thread:** PC test pass, rows NXDB-51, PRC-27b, PRC-62b
- **Commit / branch / PR:** 5e7e037e5f1f3328d7a60baba9d6fd97bd75279a / not recorded
- **Area / components under test:** desktop-rechecks-pc (other test)
- **Machine:** user PC (Windows)

## What was tested and why

NXDB-51, PRC-27b and PRC-62b rechecks

## How it was run

NEXUS Desktop test copy at engine 5e7e037e5 with its own data folder on A:, clicked through by the agent.  The PC pass recorded this run as `2026-12-22_124111Z_desktop-rechecks_0bc2a85`; the time in the name is the time of that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All three as expected.

passed 3, failed 0, skipped 0.

## Failures and analysis

None.

## Verdict: pass

All three fixes confirmed.

## How to reproduce

Build the commit named above on Windows and repeat the steps in "How it was run".

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/note-desktop-rechecks.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_124111Z_desktop-rechecks-pc_5e7e037`
