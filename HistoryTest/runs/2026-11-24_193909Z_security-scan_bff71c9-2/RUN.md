# 2026-11-24_193909Z_security-scan_bff71c9-2 — The secret-scan ignore list hides only the reviewed finding, SignPath signing job, records commit

- **Date (UTC) / duration:** 2026-11-24T19:39:09Z / 15.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: SignPath signing job (PR #21)
- **Commit / branch / PR:** bff71c93a5612fc426532e08145fd327e3578fe5 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

That .gitleaksignore hides only reviewed findings in the commits c301dea..HEAD (all of PR #19 and PR #21, so the reviewed entries are inside the range): no finding with the list, and every finding without it a reviewed entry.

## How it was run

artifacts/check_gitleaks_ignore_range.py in git mode with SCAN_BASE=c301dea: two gitleaks scans of a no-checkout shared clone (so the clone has no .gitleaksignore of its own), with and without the repository's list.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 15.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bff71c93a561` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_gitleaks_ignore_range.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_193909Z_security-scan_bff71c9-2`
