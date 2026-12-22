# 2026-12-22_153041Z_tools-mender_e31bc61 — LTX-PC-1: the conflict mender on a Windows checkout with CRLF line ends

- **Date (UTC) / duration:** 2026-12-22T15:30:41Z / 24.2 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-PC-1, LTX-X1)
- **Commit / branch / PR:** e31bc6121841f663127a30fc51710c54163bc508 / not recorded
- **Area / components under test:** tools-mender (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

scripts/mend_conflicts.py on the owner's Windows PC with core.autocrlf=true: its unit tests, and a replay of a real merge of main (0fac587f with 12713ed8), compared with the same replay on Linux.

## How it was run

Steps of pc-pass/ltx-pc-steps.md section 1, in detached worktrees on the A: drive, no commits. Run by the PC pass thread; this record was made from its two logs and its summary.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

28 unit tests pass. The replay leaves the same four blob ids as Linux: CHANGELOG c494b41c, SECURITY-LOG 317a31f2, INDEX.csv 3482c04d, README 829e59a5. 2 MENDED, 2 REBUILT, 3 LEFT, exit code 2 (some files are left for a person, as expected); unmerged files 7 before and 3 after; --check finds 0 markers. 24.2 s in total.

passed 28, failed 0, skipped 0; duration 24.2 s.

## Failures and analysis

None. The date above is when the result arrived, not the start of the run. The exit code, the count of 7 unmerged files before the tool ran, autocrlf=true and the total time come from the PC thread's summary; the logs hold the rest.

## Verdict: pass

No reason recorded.

## How to reproduce

pc-pass/ltx-pc-steps.md section 1 of the project files, or the commands in command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc1-replay.log`: log of the run
- `logs/pc1-tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_153041Z_tools-mender_e31bc61`
