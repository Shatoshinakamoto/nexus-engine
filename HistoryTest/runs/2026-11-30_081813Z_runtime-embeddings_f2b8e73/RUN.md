# 2026-11-30_081813Z_runtime-embeddings_f2b8e73 — NRT-2 full suite on main + #340: nexus-runtime and nexus-ollama

- **Date (UTC) / duration:** 2026-11-30T08:18:13Z / 888.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f2b8e73f9639a05613cc7a8044c677a75db853fe / PR #341
- **Area / components under test:** runtime-embeddings (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check after merging the passive-training PR #340 (server.rs changed on both sides), real gated tests included

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama with NEXUS_REAL_EMBED_DIR and NEXUS_REAL_VISION_MODEL set

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 936, failed 0, skipped 6 (tests); exit code 0; duration 888.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f2b8e73f9639` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_081813Z_runtime-embeddings_f2b8e73`
