# 2026-12-26_170050Z_claude-desktop_1b55740 — Desktop core, page, packaging and browser checks of the large safety-claims branch

- **Date (UTC) / duration:** 2026-12-26T17:00:50Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** 1b55740f772af716b67136613d8125a07d9fcc9c / claude/safety-claims-2-179828845032059
- **Area / components under test:** claude-desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

The desktop job of CI and two checks that CI does not have: the page in a real browser and the work loop with a scripted model.

## How it was run

On Linux in a cloud container: tests of claude-rust-core, type check and tests of claude-ui, the check of the translated texts, the packaging tests, tests/ui-smoke.mjs on the built page in Chromium with axe, scripts/work_loop_e2e.py on the built nexus-develop. claude-rust-core and its tests were also compiled for Windows (cargo check, exit 0); nothing ran on Windows.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-rust-core 862 passed, 20 ignored; claude-ui 804 passed, 3 skipped; packaging 51 passed; browser 351 passed; work loop 17 of 17.

passed 2085, failed 0, skipped 23.

## Failures and analysis

None recorded.

## Verdict: pass

All checks passed.

## How to reproduce

npm --prefix claude-ui test; npm --prefix claude-rust test; cargo test --locked -p claude-rust-core in claude-rust; npm --prefix claude-ui run build and node claude-ui/tests/ui-smoke.mjs; python3 scripts/work_loop_e2e.py BINARY

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/browser-smoke.log`: log of the run
- `logs/logs/desktop-and-page-tests.log`: log of the run
- `logs/logs/work-loop-end-to-end.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/browser-smoke-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_170050Z_claude-desktop_1b55740`
