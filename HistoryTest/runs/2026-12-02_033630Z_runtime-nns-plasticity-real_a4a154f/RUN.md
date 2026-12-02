# 2026-12-02_033630Z_runtime-nns-plasticity-real_a4a154f — NNS-12 run 1: dense Hebbian eta 2/4/8 on Qwen2.5 0.5B; LoRA lr 2e-2 diverged

- **Date (UTC) / duration:** 2026-12-02T03:36:30Z / 280.0 s
- **Requested by / task or thread:** NNS-12
- **Commit / branch / PR:** a4a154fe / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-plasticity-real (eval test)
- **Machine:** cloud container

## What was tested and why

First pass of the Hebbian versus LoRA comparison (plan NNS-12).

## How it was run

Qwen2.5 0.5B Q8 .nexus, last 4 down_proj layers, uncentred dense keys; LoRA rank 8 lr 2e-2 on the 6 facts only.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Base recall 0/6, keep 2/6 (older scoring). Hebbian eta 2: 0/6; eta 4: 0/6; eta 8: 1/6 recall, keep loss 4.39. LoRA panicked on its first step: training loss is not finite.

passed 0, failed 1, skipped not counted; duration 280.0 s.

## Failures and analysis

Writes too weak to teach; LoRA learning rate too high (non-finite loss refused by the trainer).

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `a4a154fe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_033630Z_runtime-nns-plasticity-real_a4a154f`
