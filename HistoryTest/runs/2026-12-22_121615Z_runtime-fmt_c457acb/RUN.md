# 2026-12-22_121615Z_runtime-fmt_c457acb — cargo fmt check after fixing the module order in nexus-runtime lib.rs

- **Date (UTC) / duration:** 2026-12-22T12:16:15Z / 20.1 s
- **Requested by / task or thread:** embodied network thread (ENW-33 follow-up)
- **Commit / branch / PR:** c457acbad9cd6f659c75276a760cb3bd8e5fc35d / not recorded
- **Area / components under test:** runtime-fmt (build test)
- **Machine:** cloud container

## What was tested and why

The ENW-33 commit 5117c3be put 'pub mod hands_presence_routes;' before 'pub mod fourth_mode_xiv_api;' in crates/nexus-runtime/src/lib.rs, which failed the blocking 'cargo fmt -- --check' step on main. This run checks the whole workspace with the same command after the two lines were put in the formatter's order.

## How it was run

cargo fmt -- --check from the repository root (check only, writes nothing).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped not counted; exit code 0; duration 20.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo fmt -- --check

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_121615Z_runtime-fmt_c457acb`
