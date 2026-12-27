# 2026-12-26_184631Z_runtime_6816b2b — Runtime library and programs after the merge with #606

- **Date (UTC) / duration:** 2026-12-26T18:46:31Z / 95.4 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 6816b2bfee7a7752f381552d9366c8f58da891a0 / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The hub rows CSH-31, 36 and 51 together with main: library tests and the test programs for the local request gate, the hub lab, using items over HTTP, lessons and LoRA jobs.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 95.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_184631Z_runtime_6816b2b`
