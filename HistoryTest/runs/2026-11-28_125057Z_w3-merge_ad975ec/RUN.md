# 2026-11-28_125057Z_w3-merge_ad975ec — RR-W3-100..131 reference merges of SmolLM2 base+instruct, compile, generate

- **Date (UTC) / duration:** 2026-11-28T12:50:57Z / 84.5 s
- **Requested by / task or thread:** w3-merge-quantize-train
- **Commit / branch / PR:** ad975ec377edba11685405e4162651034313d928 / claude/project-thread-evso16
- **Area / components under test:** w3-merge (e2e test)
- **Machine:** cloud container

## What was tested and why

Merge two same-family real checkpoints (linear, slerp, ties, dare) with the NumPy reference, verify arithmetic, determinism, refusals, fidelity gate, then compile (q8_0) and generate with nexus-runtime.

## How it was run

tests/real/merge/merge_pipeline.py; models HuggingFaceTB/SmolLM2-135M@93efa2f097 (base, apache-2.0, fetched directly, not in the lock yet) and SmolLM2-135M-Instruct@12fd25f773

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped not counted; exit code 0; duration 84.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad975ec377ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_125057Z_w3-merge_ad975ec`
