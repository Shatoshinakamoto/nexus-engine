# 2026-12-06_102504Z_runtime-q4h_528e17f — Q4_0H vs Q4_0 perplexity on real models

- **Date (UTC) / duration:** 2026-12-06T10:25:04Z / 396.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 528e17f9ad357402dc02d405a83ca2d7abe98dcb / not recorded
- **Area / components under test:** runtime-q4h (integration test)
- **Machine:** cloud container

## What was tested and why

Engine perplexity (512 tokens x 3 repo texts) for f16, q4_0 and q4_0-hadamard on Qwen2.5-0.5B and SmolLM2-135M

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 2, skipped 0 (tests); exit code 1; duration 396.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `528e17f9ad35` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_102504Z_runtime-q4h_528e17f`
