# 2026-12-07_074609Z_claude-ui_bb6e3b9 — DIAG-5 Runtime Diagnostics tab: claude-ui suite, typecheck, i18n, desktop core

- **Date (UTC) / duration:** 2026-12-07T07:46:09Z / 62.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bb6e3b99fc3d25044525ceab6728da885d0229f6 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

New Runtime > Diagnostics tab (RuntimeDiagnostics.tsx, lib/diagnostics.ts), endpoints diagnosticsGet/Export/Delete in claude-ui and claude-rust core (diagnosticsDelete sensitive with native confirm), honest mock preview, regenerated parity fixtures. Runs: claude-ui typecheck, i18n check, full claude-ui unit suite (incl. new diagnostics.test.ts), claude-rust-core tests (parity).

## How it was run

cd claude-ui && npm run typecheck && npm run check:i18n && npm test; cd claude-rust && cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 343, failed 0, skipped 1 (tests); exit code 0; duration 62.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bb6e3b99fc3d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_074609Z_claude-ui_bb6e3b9`
