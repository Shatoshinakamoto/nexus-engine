# 2026-12-22_113601Z_tools-mender_b080736 — Conflict mender: unit tests, a real two-sided merge of this repository's logs, marker check

- **Date (UTC) / duration:** 2026-12-22T11:36:01Z / 29.0 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-X1)
- **Commit / branch / PR:** b0807366d4705fc5da5252213025413c64daada6 (plus uncommitted changes) / not recorded
- **Area / components under test:** tools-mender (integration test)
- **Machine:** cloud container

## What was tested and why

scripts/mend_conflicts.py (plan row LTX-X1): after a merge it must keep every entry both sides added to docs/CHANGELOG.md and docs/SECURITY-LOG.md, rebuild the HistoryTest index, and leave no conflict marker; --check must find no marker in the tree. Tested because every merge of main conflicts in these files and markers were committed in sibling repositories in December 2026.

## How it was run

Three parts, see command.txt and the script text in logs/. 1: the 25 unit tests (real Git merges in temporary repositories). 2: a throw-away worktree of this repository at the commit under test; two branches each add one changelog entry, one security log entry and one recorded test run; git merge stops with conflicts; the mender runs; the merge is committed; the recorder's verify is run. 3: --check over the whole tree. Nothing in the main checkout is changed; the worktree and its two branches are removed at the end.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All parts passed; the measured wall times and the file and entry counts are in logs/output.log.

passed 25, failed 0, skipped 0 (tests); exit code 0; duration 29.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script saved in logs/mender.sh from the repository root (needs git and python3 only).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mender.sh`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113601Z_tools-mender_b080736`
