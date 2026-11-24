# 2026-11-23_135803Z_security-scan_5900045 — gitleaks over the branch commits (origin/main..HEAD)

- **Date (UTC) / duration:** 2026-11-23T13:58:03Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (shared UI step)
- **Commit / branch / PR:** 59000456f70e353c755fbc12c87a2b37fa5f9792 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secret scan of every change this branch adds: the plan documents, claude-ui (sources, tests, scripts), the ported HistoryTest recorder and its tests, and the ignore-file changes. Test fixtures build their fake credentials at run time, and the ported Python test marks its fake values with gitleaks:allow.

## How it was run

gitleaks 8.30.1 (built from the Go module proxy) git --log-opts=origin/main..HEAD --redact with the default rule set; the JSON report is written by the same command.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

gitleaks git --log-opts=origin/main..HEAD --no-banner --redact

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_135803Z_security-scan_5900045`
