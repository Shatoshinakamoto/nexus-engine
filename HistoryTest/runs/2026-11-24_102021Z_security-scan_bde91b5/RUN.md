# 2026-11-24_102021Z_security-scan_bde91b5 — gitleaks over the branch's commits desktop phases 7-10

- **Date (UTC) / duration:** 2026-11-24T10:20:21Z / 13.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: desktop phases 7-10
- **Commit / branch / PR:** bde91b519cc16c526be7c89220efae4a8f3b41fc / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secrets in any commit of the branch (origin/main..HEAD), now including the PR 5 packaging commits, with the repository's .gitleaksignore (one reviewed false positive, docs/files/gitleaks-ignore.md).

## How it was run

gitleaks 8.30.1 git --log-opts=origin/main..HEAD --redact from the repository root; the JSON report (redacted) is in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 13.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bde91b519cc1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_102021Z_security-scan_bde91b5`
