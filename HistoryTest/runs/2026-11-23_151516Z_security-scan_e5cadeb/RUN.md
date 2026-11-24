# 2026-11-23_151516Z_security-scan_e5cadeb — gitleaks over the branch commits (origin/main..HEAD)

- **Date (UTC) / duration:** 2026-11-23T15:15:16Z / 0.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** e5cadebc8c1661fcb8b243db2910c449aafb3c2f / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secrets in any commit of the redesign branch, including the new claude-electron sources and tests (test values that look like tokens are made up and marked gitleaks:allow where a rule matches).

## How it was run

gitleaks 8.30.1 git with --log-opts=origin/main..HEAD, redacted JSON report.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

gitleaks git --log-opts=origin/main..HEAD --redact

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/scan-rec2/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_151516Z_security-scan_e5cadeb`
