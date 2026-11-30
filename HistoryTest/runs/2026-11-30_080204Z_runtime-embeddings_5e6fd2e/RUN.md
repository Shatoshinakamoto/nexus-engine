# 2026-11-30_080204Z_runtime-embeddings_5e6fd2e — NRT-2 full suite on main + #338: nexus-runtime and nexus-ollama

- **Date (UTC) / duration:** 2026-11-30T08:02:04Z / 802.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5e6fd2ec204cc2dbc66a285a24cac092a2397155 / not recorded
- **Area / components under test:** runtime-embeddings (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of both crates after the embedding engine and converter changes, merged with the sweep-modes PR, real gated tests included

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama with NEXUS_REAL_EMBED_DIR and NEXUS_REAL_VISION_MODEL set

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 929, failed 0, skipped 6 (tests); exit code 0; duration 802.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5e6fd2ec204c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_080204Z_runtime-embeddings_5e6fd2e`
