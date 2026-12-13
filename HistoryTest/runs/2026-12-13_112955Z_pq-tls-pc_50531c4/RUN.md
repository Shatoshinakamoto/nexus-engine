# 2026-12-13_112955Z_pq-tls-pc_50531c4 — NTI-PC-92b: stage peers on Windows with the new DACL checks, PQ TLS

- **Date (UTC) / duration:** 2026-12-13T11:29:55Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 50531c4f / not recorded
- **Area / components under test:** pq-tls-pc (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

PC rerun of NTI-PC-92 after the nexus-p2pg Windows permission port (main 9915f799).

## How it was run

Run on the owner's Windows PC by the PC pass; summary relayed by the coordinator, recorded here.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `50531c4f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/pc92b.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_112955Z_pq-tls-pc_50531c4`
