# 2026-11-23_135803Z_security-scan_5900045-2 — gitleaks over HistoryTest/ before committing the shared UI runs

- **Date (UTC) / duration:** 2026-11-23T13:58:03Z / 0.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (shared UI step)
- **Commit / branch / PR:** 59000456f70e353c755fbc12c87a2b37fa5f9792 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secret scan of the test archive (README, INDEX.csv and every run folder recorded so far) so no token, key or credential is committed with the evidence.

## How it was run

gitleaks 8.30.1 dir HistoryTest --redact with the default rule set; the JSON report is written by the same command.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

gitleaks dir HistoryTest --no-banner --redact

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-historytest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_135803Z_security-scan_5900045-2`
