# 2026-11-28_141902Z_w1-runtime-cargo_9d2f42e — cargo test nexus-runtime nexus-ollama nexus-ternary-kernels (release)

- **Date (UTC) / duration:** 2026-11-28T14:19:02Z / 29.3 s
- **Requested by / task or thread:** W1-runtime-real-run
- **Commit / branch / PR:** 9d2f42e8e4e446b97933db04da384b194ce4b0c3 / claude/project-thread-vkwi0g
- **Area / components under test:** w1-runtime-cargo (unit test)
- **Machine:** cloud container

## What was tested and why

Crate suites after the W1 fixes.

## How it was run

cargo test --release

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 675, failed 0, skipped 5 (tests); exit code 0; duration 29.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime -p nexus-ollama -p nexus-ternary-kernels

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_141902Z_w1-runtime-cargo_9d2f42e`
