# 2026-12-26_203320Z_claude-desktop_6808b3c — Desktop core, page, browser and Lean checks of the second safety-claims branch

- **Date (UTC) / duration:** 2026-12-26T20:33:20Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** 6808b3c1b / claude/safety-claims-4-1798304686557
- **Area / components under test:** claude-desktop (integration test)
- **Machine:** cloud container

## What was tested and why

The proof checker with a real Lean, the diagnostic report, the start line of services, texts about model catalogs, and every other test of the desktop.

## How it was run

Tests of the desktop core and the page, the page in Chromium in light and dark, and the Lean checker with Lean 4.22.0 in the sandbox.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Core 871, page 819 (2 skipped), browser 353, Lean 17, all passed.

passed 2060, failed 0, skipped 2.

## Failures and analysis

First page run: one test still expected the old wording of a message; the test was changed. The first browser run used an old build of the page.

## Verdict: pass

Everything passed at the end.

## How to reproduce

Run the commands on the commit; the Lean tests need Lean 4.22.0.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/browser-smoke.log`: log of the run
- `logs/desktop-and-page-tests.log`: log of the run
- `logs/lean-real.log`: log of the run
- `logs/page-tests-repeat.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/browser-smoke-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_203320Z_claude-desktop_6808b3c`
