# 2026-12-13_000711Z_update-signing_a993542 — NTI-PC-91: hybrid .nxu signing on Windows

- **Date (UTC) / duration:** 2026-12-13T00:07:11Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9935428fd8ec98458edd4649da47612b29cbffa / not recorded
- **Area / components under test:** update-signing (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-runtime release build at a9935428f, Windows 11, throw-away keys and tiny made-up tensors.

## How it was run

update sign and update verify with v2, --classical, --require-pq and a changed bit; Get-Acl on the new mldsa65.pk8.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PARTIAL. The 6 command checks pass, including pq_required for a --classical file. The owner-only ACL check fails: the key gets no ACL of its own. With --key in a folder on A: it inherits Authenticated Users: Modify, so other accounts on the PC can read and replace it. In the default profile folder it would inherit owner, SYSTEM and Administrators only.

passed 6, failed 1, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Signing works; key file protection depends on the folder.

## How to reproduce

Check out commit `a9935428fd8e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti91.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_000711Z_update-signing_a993542`
