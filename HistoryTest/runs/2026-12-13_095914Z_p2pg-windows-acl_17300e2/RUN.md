# 2026-12-13_095914Z_p2pg-windows-acl_17300e2 — nexus-p2pg Windows owner/DACL checks for stage seed/trust files and ledger (NTI-PC-92 follow-up)

- **Date (UTC) / duration:** 2026-12-13T09:59:14Z / 4.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 17300e2a / not recorded
- **Area / components under test:** p2pg-windows-acl (unit test)
- **Machine:** cloud container

## What was tested and why

Port of the C++ secure_file.cpp DACL rules to crates/nexus-p2pg (winacl.rs, files.rs, ledger.rs) so nexus-runtime stage runs on Windows instead of exiting 2.

## How it was run

Windows-target clippy with mingw-w64 (compile + lint of the cfg(windows) code incl. the Windows test), Linux clippy, nexus-p2pg tests and nexus-runtime p2pg_stage tests. The Windows test itself runs only on the PC (NTI-PC-92).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 0; exit code 0; duration 4.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

apt-get install gcc-mingw-w64-x86-64; rustup target add x86_64-pc-windows-gnu; bash p2pg_win.sh

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/p2pg_win.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095914Z_p2pg-windows-acl_17300e2`
