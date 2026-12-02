# 2026-12-02_013610Z_lora-dp-real_c08c447 — LoRA DP on Qwen 2.5 0.5B, noise 1.0

- **Date (UTC) / duration:** 2026-12-02T01:36:10Z / 424.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c08c447 / claude/project-thread-ys5ujq
- **Area / components under test:** lora-dp-real (e2e test)
- **Machine:** cloud container

## What was tested and why

train-lora on a real .nexus model, plain vs --dp-noise 1.0 (clip 1.0, delta 1e-5), 32 rows, batch 8, 16 steps, lr 5e-4

## How it was run

python3 -I real_dp.py (script archived in artifacts); model qwen2.5-0.5b-instruct-fp16.gguf sha256 8e0ae26000627ed62de0e78e41860af70094558b9d2913385c842a6aa06cf3fc compiled to .nexus F16

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 424.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c08c447` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/real_dp.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_013610Z_lora-dp-real_c08c447`
