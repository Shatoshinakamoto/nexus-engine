# 2026-12-22_170404Z_claude-rust_56b7b4d — Settings import plan and 9router save question: every change is named

- **Date (UTC) / duration:** 2026-12-22T17:04:04Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** 56b7b4d20357972b420260be6ffc74be1e9d4d34 / not recorded
- **Area / components under test:** claude-rust (integration test)
- **Machine:** cloud container

## What was tested and why

Settings import (desktop and nexus-settings) names every change before it asks, asks long plans in up to four parts, refuses what a store refuses before the question, and keeps your values where the file is redacted; the 9router save question lists every provider; the questions before a check, a fast scan and a sandbox run show the whole command.

## How it was run

Linux cloud container, Rust 1.100.1, Node 22. The change merged with main at 791f714c. No window was opened: the dialogs are answered by the test stand-in, which records their text.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Core 711 passed, 19 ignored (they need real programs or models). Interface 666 passed, 3 skipped. Packaging scripts 42 passed. Type check and text catalog check passed.

passed 1419, failed 0, skipped 22.

## Failures and analysis

None.

## Verdict: pass

All checks that run without a window or a real model passed.

## How to reproduce

RUST_MIN_STACK=67108864 cargo test --locked --manifest-path claude-rust/Cargo.toml -p claude-rust-core; the npm commands above from the repository root after npm ci in claude-ui and claude-rust.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ev68/core.log`: log of the run
- `logs/ev68/i18n.log`: log of the run
- `logs/ev68/pack.log`: log of the run
- `logs/ev68/ui-test.log`: log of the run
- `logs/ev68/ui-types.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_170404Z_claude-rust_56b7b4d`
