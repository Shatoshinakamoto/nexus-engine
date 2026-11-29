# 2026-11-29_122118Z_grow_a7a823f — Grow integration tests with the kinship check

- **Date (UTC) / duration:** 2026-11-29T12:21:18Z / 2.1 s
- **Requested by / task or thread:** grow-nxm-models thread
- **Commit / branch / PR:** a7a823f3c5e665633cedc0872a25fe29a6143e21 / claude/project-thread-jh4n8n
- **Area / components under test:** grow (integration test)
- **Machine:** cloud container

## What was tested and why

Synthetic-GGUF integration tests for nexus-runtime grow after adding the kinship check: unrelated sources refused unless allow_unrelated, fine-tunes accepted, report lists kinship by file name, no host path in the error.

## How it was run

cargo test --release -p nexus-runtime --test grow_native

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0; exit code 0; duration 2.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a7a823f3c5e6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_122118Z_grow_a7a823f`
