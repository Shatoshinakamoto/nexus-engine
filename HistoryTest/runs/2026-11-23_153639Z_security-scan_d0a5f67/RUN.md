# 2026-11-23_153639Z_security-scan_d0a5f67 — gitleaks over HistoryTest/ before committing the docs-step runs

- **Date (UTC) / duration:** 2026-11-23T15:36:39Z / 0.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron docs step)
- **Commit / branch / PR:** d0a5f6710aefe270882a9bd03452767264dc292b (plus uncommitted changes) / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secret scan of the whole test archive, including the five runs recorded for d0a5f67 and the reported run of development checks, before they are committed.

## How it was run

gitleaks 8.30.1 dir HistoryTest --redact, JSON report in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.6 s.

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
- `results/glh.PXfPtU/gitleaks-historytest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_153639Z_security-scan_d0a5f67`
