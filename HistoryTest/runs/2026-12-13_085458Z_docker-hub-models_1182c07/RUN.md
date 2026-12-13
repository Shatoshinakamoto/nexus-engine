# 2026-12-13_085458Z_docker-hub-models_1182c07 — NTI-PC-MM-8: real Docker Hub model download on Windows

- **Date (UTC) / duration:** 2026-12-13T08:54:58Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1182c07bf7bd179700da776f310989fb93658536 / not recorded
- **Area / components under test:** docker-hub-models (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

claude-rust-core at 1182c07bf, Windows 11.

## How it was run

cargo test -p claude-rust-core --test nti121_real_dockerhub -- --ignored --nocapture.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PASS 1/1 in 8.2 s. Search, tags and manifest answered, and the 105,454,144-byte SmolLM2-135M-Instruct-Q4_K_M.gguf matched its SHA-256 ed5fa30c487b282ec156c29062f1222e5c20875a944ac98289dbd242e947f747. No 429.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

The test passed.

## How to reproduce

Check out commit `1182c07bf7bd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mm8.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_085458Z_docker-hub-models_1182c07`
