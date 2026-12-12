# 2026-12-12_224115Z_claude-rust_69e6455 — NTI-94 Mathlib gate: nexus lean check --lake-project (Mathlib v4.22.0 cache, Lean 4.22.0, bubblewrap)

- **Date (UTC) / duration:** 2026-12-12T22:41:15Z / 14.0 s
- **Requested by / task or thread:** NTI verification rows
- **Commit / branch / PR:** 69e6455cda3ec58407da58a492dd3f897acc2626 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 14.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

lake exe cache get in a project requiring mathlib v4.22.0; then NEXUS_BIN=... LEAN=... LAKE_PROJECT=... bash scripts/research/nti94_mathlib_gate.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_224115Z_claude-rust_69e6455`
