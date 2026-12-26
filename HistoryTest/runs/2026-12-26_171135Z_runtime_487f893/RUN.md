# 2026-12-26_171135Z_runtime_487f893 — Runtime, hub library and runtime HTTP tests: collections, works with, quant tag, reports

- **Date (UTC) / duration:** 2026-12-26T17:11:35Z / 576.9 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 487f8938889ae749edd837a621849a17f5fe2e22 / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

CSH-34, CSH-49, CSH-53, CSH-55 after the merge with #602

## How it was run

cargo test, debug build, one job

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1825, failed 0, skipped 10 (tests); exit code 0; duration 576.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked --no-fail-fast --lib --test request_gate --test share_hub_lab --test share_use_http -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_171135Z_runtime_487f893`
