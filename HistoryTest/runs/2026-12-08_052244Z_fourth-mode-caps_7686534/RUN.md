# 2026-12-08_052244Z_fourth-mode-caps_7686534 — Fourth mode CAP evidence: all TEST_FILES (CAP-114 neural firing view)

- **Date (UTC) / duration:** 2026-12-08T05:22:44Z / 2334.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 76865342a22a30c9760f7b6e34b4715bc471be99 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every fourth-mode CAP test file except fourth_mode_ix_x_real (needs real model weights); adds cap114_live_neural_firing_view (real compiled model, firing routes, SSE, desktop wiring).

## How it was run

cargo test per TEST_FILES file, --test-threads=1, CARGO_INCREMENTAL=0, line-tables-only debug info

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1580, failed 0, skipped 0 (tests); exit code 0; duration 2334.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_052244Z_fourth-mode-caps_7686534`
