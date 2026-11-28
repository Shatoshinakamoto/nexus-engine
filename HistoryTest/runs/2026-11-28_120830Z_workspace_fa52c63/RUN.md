# 2026-11-28_120830Z_workspace_fa52c63 — First full Rust workspace run after the build fix

- **Date (UTC) / duration:** 2026-11-28T12:08:30Z / 24.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fa52c6384e6c366c23f0cf599e9ae6f3655f9982 (plus uncommitted changes) / not recorded
- **Area / components under test:** workspace (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test --workspace on main fa52c63 plus the uncommitted fix for the 10 nexus-runtime compile errors (sandboxed converter constants, pre_exec return types and unsafe blocks) and the corrected seccomp jump layout

## How it was run

cargo test --workspace --no-fail-fast in the cloud container, Rust 1.97.0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 948, failed 3, skipped 13 (tests); exit code 101; duration 24.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `fa52c6384e6c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_120830Z_workspace_fa52c63`
