# 2026-11-23_210307Z_security-scan_c03ea9b — gitleaks over the branch's commits, with the three gateway commits

- **Date (UTC) / duration:** 2026-11-23T21:03:07Z / 4.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway: last checks before push
- **Commit / branch / PR:** c03ea9bd3146b8652d1cc639bdf913e7d10b1f36 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secrets in any commit of the branch (origin/main..HEAD), now including 1a29e77, ec6d3e1 and the records commit c03ea9b, with the repository's .gitleaksignore (one reviewed false positive, docs/files/gitleaks-ignore.md).

## How it was run

gitleaks 8.30.1 git --log-opts=origin/main..HEAD --redact from the repository root; the JSON report (redacted) is in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c03ea9bd3146` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_210307Z_security-scan_c03ea9b`
