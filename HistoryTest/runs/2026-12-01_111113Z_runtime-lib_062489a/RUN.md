# 2026-12-01_111113Z_runtime-lib_062489a — nexus-runtime library tests after DeepSeek-V2 chat format and picture mailbox

- **Date (UTC) / duration:** 2026-12-01T11:11:13Z / 16.0 s
- **Requested by / task or thread:** Mid-prompt injection thread, MPI-2/MPI-3
- **Commit / branch / PR:** 062489a2fba1be040812ec2b3aaa006e570682ce / claude/project-thread-i2euww
- **Area / components under test:** runtime-lib (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime library unit tests after the tokenizer (DeepSeek-V2 turns), serving (Queued picture entries) and inject route changes.

## How it was run

cargo test --release -p nexus-runtime --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 822, failed 0, skipped 3 (tests); exit code 0; duration 16.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `062489a2fba1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_111113Z_runtime-lib_062489a`
