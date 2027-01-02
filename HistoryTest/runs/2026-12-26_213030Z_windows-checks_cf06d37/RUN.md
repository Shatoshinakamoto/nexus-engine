# 2026-12-26_213030Z_windows-checks_cf06d37 — Windows checks of the second safety-claims branch (X-1 to X-15), first results

- **Date (UTC) / duration:** 2026-12-26T21:30:30Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** cf06d37b1 / main (#612)
- **Area / components under test:** windows-checks (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

The Windows checks of the second batch: key files, content check, desktop tests, free-space floor.

## How it was run

By command on a Windows PC, build of main at cf06d37b1, on a drive that other accounts may change. No graphics card used.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

X-1 to X-7 and X-15 passed, X-12 failed, the others were not run yet. See results/windows-checks.md.

passed 8, failed 1, skipped 7.

## Failures and analysis

X-12: the update commands checked no free-space floor.

## Verdict: partial

One check failed and some are open.

## How to reproduce

Build main at cf06d37b1 on Windows and repeat the commands.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/windows-checks.md`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_213030Z_windows-checks_cf06d37`
