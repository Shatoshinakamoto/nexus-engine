# 2026-11-24_035137Z_security-scan_61d05b2 — gitleaks over the branch's commits at the records commit of the first-run setup (after the review fixes)

- **Date (UTC) / duration:** 2026-11-24T03:51:37Z / 5.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup: last checks before push
- **Commit / branch / PR:** 61d05b253ac5ab92e65c4a98053f4823a7ab6688 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secrets in any commit of the branch (origin/main..HEAD), now including the first-run setup commit 7ceaacf, the review-fix commit 14fc234, the race-fix commit 582c3d0 and the commit with its recorded runs, with the repository's .gitleaksignore (one reviewed false positive, docs/files/gitleaks-ignore.md).

## How it was run

gitleaks 8.30.1 git --log-opts=origin/main..HEAD --redact from the repository root; the JSON report (redacted) is in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `61d05b253ac5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_035137Z_security-scan_61d05b2`
