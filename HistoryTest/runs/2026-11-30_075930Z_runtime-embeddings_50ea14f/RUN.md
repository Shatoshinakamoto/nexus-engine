# 2026-11-30_075930Z_runtime-embeddings_50ea14f — NRT-2 full suite: nexus-runtime and nexus-ollama after native embeddings

- **Date (UTC) / duration:** 2026-11-30T07:59:30Z / 115.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 50ea14f86580bd97a0d74d522a3466fc9a83b9d7 / not recorded
- **Area / components under test:** runtime-embeddings (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of both crates after the embedding engine and converter changes, real gated tests included

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama with NEXUS_REAL_EMBED_DIR and NEXUS_REAL_VISION_MODEL set

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 86, failed 0, skipped 0 (tests); exit code -15; duration 115.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code -15.

## How to reproduce

Check out commit `50ea14f86580` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_075930Z_runtime-embeddings_50ea14f`
