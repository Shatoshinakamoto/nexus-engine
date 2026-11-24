# 2026-11-23_151517Z_security-scan_e5cadeb — gitleaks over HistoryTest/ before committing the Electron runs

- **Date (UTC) / duration:** 2026-11-23T15:15:17Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** e5cadebc8c1661fcb8b243db2910c449aafb3c2f / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secrets in the archived test runs (logs, net logs, results) before they are committed.

## How it was run

gitleaks 8.30.1 dir HistoryTest, redacted JSON report.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

gitleaks dir HistoryTest --redact

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_151517Z_security-scan_e5cadeb`
