# 2026-12-26_142124Z_claude-ui_e41fda3 — NEXUS Desktop UI tests and the Models > Loaded page

- **Date (UTC) / duration:** 2026-12-26T14:21:24Z / not recorded
- **Requested by / task or thread:** Fix Desktop RAM spike and model eject
- **Commit / branch / PR:** e41fda3cc91946b64c2482c3564e01783ec48663 (plus uncommitted changes) / claude/project-thread-b7mhkm
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Type check, unit tests and a picture of the new page on demo data.

## How it was run

npm test in claude-ui; Playwright picture of the built UI

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All UI tests pass.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

ui-smoke.mjs (not in CI) still reports sandboxed runs are shown off, as on main fcc34471.

## Verdict: pass

All tests pass.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/models-loaded.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ui2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142124Z_claude-ui_e41fda3`
