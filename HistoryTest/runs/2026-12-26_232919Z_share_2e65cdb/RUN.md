# 2026-12-26_232919Z_share_2e65cdb — PR 595 with main fa822c1b9: tests of the touched packages

- **Date (UTC) / duration:** 2026-12-26T23:29:19Z / not recorded
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 2e65cdb995a334484db4b3a2a4cff1463bd5c24e (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-share, nexus-embodb, nexus-distil, nexus-bench, the runtime library with its six sharing test programs, the desktop core and nexus terminal program, the desktop page and the browser check, clippy for the workspace, the quick checks, after merging main (pull requests 589, 601, 611, 612).

## How it was run

Debug builds in the cloud container.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

the cargo, npm and script commands named under 'what'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lc.log`: log of the run
- `logs/m-browser.log`: log of the run
- `logs/m-clippy.log`: log of the run
- `logs/m-core.log`: log of the run
- `logs/m-desk.log`: log of the run
- `logs/m-rt.log`: log of the run
- `logs/m-share.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_232919Z_share_2e65cdb`
