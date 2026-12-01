# 2026-12-01_093359Z_runtime-cube_cb207cb — RCR-10 slice pipeline re-measured on a 12-core PC

- **Date (UTC) / duration:** 2026-12-01T09:33:59Z / not recorded
- **Requested by / task or thread:** Claude (Remote Control on owner PC)
- **Commit / branch / PR:** cb207cb4b8e7f7b4f411ff5c98585f7145473a99 / main
- **Area / components under test:** runtime-cube (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Re-measure the Rubik's Cube slice pipeline (RCR-10) against the batched whole pass and serial sessions on the owner's 12-core PC, with a real model (llama3.2:1b, Ollama blob sha256 74701a8c35f6c8d9a4b91f3f3497643001d63e0c7a84e085bed452548fa88d45) compiled to q8_0 on the A: drive.

## How it was run

cube_bench example from a temporary worktree at commit cb207cb on A:; 4/8/16/32 sessions x 16 tokens; modes serial, whole (8 and 12 threads), pipeline (2/4/8 slices x 1/2 threads). 33 runs, greedy decoding.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 33 runs finished; generated ids identical across modes for each session count. tok/s whole/serial/best pipeline: 4 sessions 25.74/9.95/24.84; 8: 39.42/9.81/20.52; 16: 30.15/8.08/26.68; 32: 52.47/9.76/35.02 (whole with 12 threads 42.53). The batched whole pass stays fastest on 12 cores; the slice pipeline does not beat it.

passed 33, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo run --release -p nexus-runtime --example cube_bench -- <model.nexus> (see docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md section 3a)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_093359Z_runtime-cube_cb207cb`
