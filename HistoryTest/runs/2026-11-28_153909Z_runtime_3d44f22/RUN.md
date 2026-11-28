# 2026-11-28_153909Z_runtime_3d44f22 — Full workspace suite with native backends

- **Date (UTC) / duration:** 2026-11-28T15:39:09Z / 316.3 s
- **Requested by / task or thread:** native backends thread
- **Commit / branch / PR:** 3d44f2228d183fec65ea30c7b23e1f3f067b1aa9 (plus uncommitted changes) / claude/project-thread-od4h92
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test --workspace on the branch after merging main: proves the native backends and the updated merge catalog tests do not break any other crate.

## How it was run

cargo test --workspace

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 946, failed 1, skipped 10 (tests); exit code 101; duration 316.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --workspace

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_153909Z_runtime_3d44f22`
