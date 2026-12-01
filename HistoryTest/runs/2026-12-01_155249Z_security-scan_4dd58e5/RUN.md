# 2026-12-01_155249Z_security-scan_4dd58e5 — Secret scan: gitleaks over the branch commits and the built site

- **Date (UTC) / duration:** 2026-12-01T15:52:49Z / 22.6 s
- **Requested by / task or thread:** Rebuild the public NEXUS website
- **Commit / branch / PR:** 4dd58e5d20ab602905ed5b6882ffa31873ca018d (plus uncommitted changes) / claude/project-thread-b7tykl
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

gitleaks 8.30.1 (built from source with Go, so it prints no version) over the branch's commits not on main and over the built site folder, before publishing to Vercel.

## How it was run

gitleaks detect --source . --log-opts=origin/main..HEAD --redact; gitleaks detect --no-git --source site --redact. Exit code 1 means findings; each was reviewed.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

One finding in each scan, the same line: rule generic-api-key on site/reference/commands/index.html line 100, a link labelled verify-api15-decision.py (a script name in the command index, not a secret). Reviewed by reading the line: false positive. No other findings.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 22.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Same commands with gitleaks 8.30.1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_155249Z_security-scan_4dd58e5`
