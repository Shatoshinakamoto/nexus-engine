# 2026-12-02_034400Z_runtime-nns-plasticity-real_a4a154f — NNS-12 run 2: dense Hebbian eta 16/32/64 vs LoRA lr 5e-3 without replay on Qwen2.5 0.5B

- **Date (UTC) / duration:** 2026-12-02T03:44:00Z / 710.0 s
- **Requested by / task or thread:** NNS-12
- **Commit / branch / PR:** a4a154fe / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-plasticity-real (eval test)
- **Machine:** cloud container

## What was tested and why

Stronger Hebbian writes and a lower LoRA rate (plan NNS-12).

## How it was run

As run 1 with etas 16, 32, 64 and LoRA lr 5e-3, 40 steps, facts only.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Base recall 0/6, paraphrase 0/6, keep loss 3.746, keep 5/6. eta 16: 1/6, 1/6, 6.48, 1/6. eta 32: 3/6, 3/6, 10.12, 0/6. eta 64: 0/6, 0/6, 15.64, 0/6. LoRA: 0/6, 0/6, 8.16, 0/6 (298 s, final loss 2.87).

passed 0, failed 1, skipped not counted; duration 710.0 s.

## Failures and analysis

Hebbian writes bleed into every prompt; LoRA without replay forgets general answers.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `a4a154fe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_034400Z_runtime-nns-plasticity-real_a4a154f`
