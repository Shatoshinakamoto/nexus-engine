# 2026-12-05_204149Z_runtime_03f4022 — Re-run of the 3 failing runtime tests with NEXUS_CPU_KERNELS=classic

- **Date (UTC) / duration:** 2026-12-05T20:41:49Z / 0.6 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-5)
- **Commit / branch / PR:** 03f40226e5af5ef17e1f342452ac265cfd579e91 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Checks whether the 3 failures in run 2026-12-05_203546Z_runtime_03f4022 depend on the new kernels: same tests with the old kernels.

## How it was run

NEXUS_CPU_KERNELS=classic cargo test --release -p nexus-runtime on the 3 named tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 3, skipped 0 (tests); exit code 101; duration 0.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

NEXUS_CPU_KERNELS=classic cargo test --release -p nexus-runtime --no-fail-fast --lib --test desktop_tasks_server --test direct_load -- fourth_mode_developer_api desktop_tasks_cover_slices links_leading_outside

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_204149Z_runtime_03f4022`
