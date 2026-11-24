# 2026-11-24_042159Z_security-scan_26d85e6 — gitleaks over the branch's commits at the PR 4c records commit 26d85e6

- **Date (UTC) / duration:** 2026-11-24T04:21:59Z / 5.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, last checks before push
- **Commit / branch / PR:** 26d85e66a486f63265686b89e8737987771cce40 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secrets in any commit of the branch (origin/main..HEAD), now including the PR 4c commits 7e0b559, 2257ac1 and 26d85e6 and the merge of main 0ac200c, with the repository's .gitleaksignore (one reviewed false positive, docs/files/gitleaks-ignore.md).

## How it was run

gitleaks 8.30.1 git --log-opts=origin/main..HEAD --redact from the repository root; the JSON report (redacted) is in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `26d85e66a486` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_042159Z_security-scan_26d85e6`
