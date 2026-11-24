# 2026-11-23_210311Z_security-scan_c03ea9b — The secret-scan ignore list hides only the reviewed finding, in the branch's commits

- **Date (UTC) / duration:** 2026-11-23T21:03:11Z / 10.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway: last checks before push
- **Commit / branch / PR:** c03ea9bd3146b8652d1cc639bdf913e7d10b1f36 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

That .gitleaksignore hides nothing but the reviewed false positive (line 10 of the parity fixtures) in the branch's commits, now with the three gateway commits: no finding with the list, and every finding without it a reviewed entry.

## How it was run

artifacts/check_gitleaks_ignore.py in git mode: two gitleaks scans of a no-checkout shared clone (so the clone has no .gitleaksignore of its own), with and without the repository's list.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 10.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c03ea9bd3146` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_gitleaks_ignore.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_210311Z_security-scan_c03ea9b`
