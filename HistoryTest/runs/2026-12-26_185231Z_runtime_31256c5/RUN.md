# 2026-12-26_185231Z_runtime_31256c5 — Runtime library and programs after the merge with #606

- **Date (UTC) / duration:** 2026-12-26T18:52:31Z / 280.2 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 31256c534757e9abb85c2a880d133bd9191f7761 / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The hub rows CSH-31, 36 and 51 together with main: library tests and the test programs for the local request gate, the hub lab, using items over HTTP, lessons and LoRA jobs. The run before this one did not compile: main had two new record kinds.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1852, failed 0, skipped 10 (tests); exit code 0; duration 280.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_185231Z_runtime_31256c5`
