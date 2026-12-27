# 2026-12-26_190329Z_workspace-lint_d862278 — Lint of every crate, desktop core and window suites on the merged tree before the pull request

- **Date (UTC) / duration:** 2026-12-26T19:03:29Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** d862278a4197378eb7185c0a56ec88992bfa5792 / not recorded
- **Area / components under test:** workspace-lint (build test)
- **Machine:** cloud container

## What was tested and why

Does the tree with main of 26 December (#606) merged in pass the lint step of the Actions, and do the parts that both sides changed still pass?

## How it was run

cargo clippy --locked --workspace --all-targets -- -D warnings; cargo fmt -- --check; cargo test --no-fail-fast --locked -p claude-rust-core; npm run typecheck and npm test in claude-ui.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Lint and format clean. Desktop core library 824 passed (9 ignored), window 822 passed (2 skipped).

passed 1646, failed 0, skipped not counted.

## Failures and analysis

None. Not run here: release builds, the tests of the other crates, the end-to-end tiers that need release programs, container and Windows jobs.

## Verdict: pass

No reason recorded.

## How to reproduce

the same commands

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/desk3/cr_all3.log`: log of the run
- `logs/desk3/ui_tc.log`: log of the run
- `logs/desk3/ws.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_190329Z_workspace-lint_d862278`
