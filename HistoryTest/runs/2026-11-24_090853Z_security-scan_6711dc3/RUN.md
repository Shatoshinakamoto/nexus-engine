# 2026-11-24_090853Z_security-scan_6711dc3 — gitleaks over the branch's commits PR 6 backend APIs

- **Date (UTC) / duration:** 2026-11-24T09:08:53Z / 9.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 6 backend APIs
- **Commit / branch / PR:** 6711dc3058c44e6b4c972a24f321cae9be880187 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secrets in any commit of the branch (origin/main..HEAD), now including the PR 5 packaging commits, with the repository's .gitleaksignore (one reviewed false positive, docs/files/gitleaks-ignore.md).

## How it was run

gitleaks 8.30.1 git --log-opts=origin/main..HEAD --redact from the repository root; the JSON report (redacted) is in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 9.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `6711dc3058c4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_090853Z_security-scan_6711dc3`
