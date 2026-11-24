# 2026-11-23_153529Z_security-scan_d0a5f67 — gitleaks over the branch commits (origin/main..HEAD) after the docs commit

- **Date (UTC) / duration:** 2026-11-23T15:35:29Z / 0.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron docs step)
- **Commit / branch / PR:** d0a5f6710aefe270882a9bd03452767264dc292b / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secret scan of every commit on the branch since main, including d0a5f67 (docs, test and comment changes).

## How it was run

gitleaks 8.30.1 git --log-opts=origin/main..HEAD --redact, JSON report in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.7 s.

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
- `results/gl.Okr25J/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_153529Z_security-scan_d0a5f67`
