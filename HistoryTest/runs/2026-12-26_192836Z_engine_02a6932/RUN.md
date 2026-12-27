# 2026-12-26_192836Z_engine_02a6932 — Engine batch on the merged code: library tests, lint and interface

- **Date (UTC) / duration:** 2026-12-26T19:28:36Z / not recorded
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 02a6932c7863d8122b8e179e116faba5106f7a26 / claude/engine-pc-records-1798302412
- **Area / components under test:** engine (unit test)
- **Machine:** cloud container

## What was tested and why

The whole engine batch after merging main with the release changes: nothing of either side was lost, and the 65 module headers changed no behaviour.

## How it was run

Linux cloud container, debug builds, one crate at a time for lack of memory. The runtime tests ran at the parent commit of this record's commit, which differs in documents and one Python text only.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Library tests of nexus-runtime, -ollama, -proxy, -detect, -airlock, -swarm, -mesh, -catdb and -router9: 2655 passed, 10 ignored. claude-ui: 823 unit tests and 397 browser checks passed. clippy with -D warnings is clean for the changed programs. Integration tests under tests/ did not run in this record.

passed 3875, failed 0, skipped 10.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

See command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rt.log`: log of the run
- `logs/t1.log`: log of the run
- `logs/t3.log`: log of the run
- `logs/ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_192836Z_engine_02a6932`
