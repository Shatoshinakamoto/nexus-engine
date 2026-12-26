# 2026-12-26_195500Z_lora-service_e6627d6 — LTS-PC-2: the same LoRA training on the cloud machine and on the Windows PC

- **Date (UTC) / duration:** 2026-12-26T19:55:00Z / 252.0 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** e6627d6aa1413dc243351eecb7dabfa4ab4ec6aa / not recorded
- **Area / components under test:** lora-service (other test)
- **Machine:** user PC (Windows)

## What was tested and why

How far two honest trainings of the same job are apart on two different machines. The service calls two trainings equal at 2 percent or less in every matrix.

## How it was run

Qwen2.5-0.5B-Instruct Q4_K_M, 40 public GSM8K rows, 40 steps, batch 1, rank 8, learning rate 1e-4, processor only; compared with lts_pc2_compare.py against the cloud machine's adapter (SHA-256 adfa1abc...594f1e).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Largest difference in one matrix 0.3036 percent, over all 168 matrices 0.0483 percent. The file against itself: same file, 0. Loss 1.1414 to 0.4027 in 240 s; other checks ran beside it, so this is no speed number.

passed 2, failed 0, skipped not counted; duration 252.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `e6627d6aa141` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lts-pc-2.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195500Z_lora-service_e6627d6`
