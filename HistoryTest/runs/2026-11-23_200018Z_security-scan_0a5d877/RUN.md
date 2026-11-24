# 2026-11-23_200018Z_security-scan_0a5d877 — gitleaks without the ignore list: only the reviewed finding?

- **Date (UTC) / duration:** 2026-11-23T20:00:18Z / 4.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: final scans before push
- **Commit / branch / PR:** 0a5d877fe2f5f0aac52e9590999cf4063d9fc5e7 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Whether .gitleaksignore hides only the reviewed finding (claude-rust/parity/fixtures.json line 10) and no other: the same branch scan with the ignore list turned off, every finding compared with the list (docs/files/gitleaks-ignore.md).

## How it was run

artifacts/check_gitleaks_ignore.py runs gitleaks 8.30.1 git --log-opts=origin/main..HEAD --redact --gitleaks-ignore-path /nonexistent and exits 0 only when there is at least one finding and every finding is a listed entry.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 4.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `0a5d877fe2f5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_gitleaks_ignore.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_200018Z_security-scan_0a5d877`
