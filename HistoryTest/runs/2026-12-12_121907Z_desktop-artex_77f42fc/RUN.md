# 2026-12-12_121907Z_desktop-artex_77f42fc — ARTEX desktop panel (ARX-10): shell parity after adding artex proxy actions

- **Date (UTC) / duration:** 2026-12-12T12:19:07Z / 0.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 77f42fc5 / not recorded
- **Area / components under test:** desktop-artex (integration test)
- **Machine:** cloud container

## What was tested and why

Added artexStatus/Health/CreateEngagement/Findings to both endpoint tables + action lists; regenerated parity fixtures. Parity test confirms claude-ui and claude-rust resolve the same routes and share the same allow-lists/sensitivity.

## How it was run

cargo test -p claude-rust-core --test parity (from claude-rust/)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p claude-rust-core --test parity

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_121907Z_desktop-artex_77f42fc`
