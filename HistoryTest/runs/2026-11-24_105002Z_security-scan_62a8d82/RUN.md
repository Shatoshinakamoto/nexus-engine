# 2026-11-24_105002Z_security-scan_62a8d82 — The secret-scan ignore list hides only the reviewed findings, over the whole PR #19 history and the new commits

- **Date (UTC) / duration:** 2026-11-24T10:50:02Z / 24.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows-run fixes after PR #19
- **Commit / branch / PR:** 62a8d8294b3113f70c4386cec99014c4fd81b638 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

That .gitleaksignore hides nothing but its reviewed entries, scanned over c301dea..HEAD (main before PR #19 to now), because origin/main..HEAD no longer reaches the reviewed findings.

## How it was run

artifacts/check_gitleaks_ignore_range.py (the usual check with the base taken from SCAN_BASE) in git mode: two gitleaks scans of a no-checkout shared clone, with and without the list.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 24.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

SCAN_BASE=c301dea python3 -I check_gitleaks_ignore_range.py gitleaks git

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_gitleaks_ignore_range.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_105002Z_security-scan_62a8d82`
