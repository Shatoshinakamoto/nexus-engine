# 2026-12-13_065459Z_update-signing_a9075ed — NTI-PC-91b: owner-only signing keys on Windows

- **Date (UTC) / duration:** 2026-12-13T06:54:59Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9075edb2fbb02ae6b2a05533242229d57474e8f / not recorded
- **Area / components under test:** update-signing (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-runtime release build at a9075edb2, Windows 11, throw-away keys.

## How it was run

update sign with a new key folder on A:, icacls on folder and keys, a key opened to Authenticated Users, the default key path, and a Linux-signed v2 file.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PASS 9/9. Folder and both keys list only the user, with no inherited entries. An opened key is refused with signing-key-file-not-private or pq-key-file-not-private, exit 1, and no file is written. The Linux-signed v2 file verifies with --require-pq.

passed 9, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Every check passed.

## How to reproduce

Check out commit `a9075edb2fbb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/NTI-PC-91b.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_065459Z_update-signing_a9075ed`
