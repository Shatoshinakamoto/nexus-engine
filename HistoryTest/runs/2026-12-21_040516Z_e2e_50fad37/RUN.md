# 2026-12-21_040516Z_e2e_50fad37 — E2E suite validation + tier 1-2 F-20 repo-rule checks for the A2A client files

- **Date (UTC) / duration:** 2026-12-21T04:05:16Z / 16.6 s
- **Requested by / task or thread:** Evaluate A2A protocol support thread (A2A-2)
- **Commit / branch / PR:** 50fad37586cba43595b8c8d212067b341ccf5fc5 (plus uncommitted changes) / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

The tier 1-2 F-20 checks fail on any new source file without CWE/NIST in its first 1,500 chars or a feature page without CWE + NIST/OWASP/ASVS; A2A-2 adds a2a_client.rs, a2a_client_e2e.rs and three docs pages.

## How it was run

run_e2e.py --validate-suite, then --tier 1/2 --feature F-20. The other tier 1-2 tests need release binaries and built JS packages this cloud clone has not built; they are outside this change and not run here.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 16.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `50fad37586cb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_040516Z_e2e_50fad37`
