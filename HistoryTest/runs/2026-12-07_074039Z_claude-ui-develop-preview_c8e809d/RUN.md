# 2026-12-07_074039Z_claude-ui-develop-preview_c8e809d — Develop › Quality after-commit re-audit and .gitignore notice, browser preview click-through (10/10)

- **Date (UTC) / duration:** 2026-12-07T07:40:39Z / 90.0 s
- **Requested by / task or thread:** QAH-15 QAH-16
- **Commit / branch / PR:** c8e809d0d40f60547a1f4aae70b21bd1b47ed867 / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

QAH-15/16 in the browser preview with the demo bridge: current commit shown, .gitignore notice and 'Add to .gitignore', after-commit option off by default, a simulated new commit re-runs the approved check within one 60 s poll, the choice is kept, no page errors.

## How it was run

npm run build && npm run preview (127.0.0.1:4173); node shoot.mjs OUT (Playwright Chromium). First attempt (9/10) checked the option after reload, but the demo bridge forgets attached folders on reload; the check now reads the kept choice from storage (harness fix, no product change). Screenshots kept outside the repo (project files develop-tab/2026-12-07-quality/01-overview-commit-gitignore.png, 02-after-commit-reaudit.png).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

10/10 checks passed, no page errors.

passed 10, failed 0, skipped not counted; duration 90.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c8e809d0d40f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/results.json`: other evidence
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/build.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_074039Z_claude-ui-develop-preview_c8e809d`
