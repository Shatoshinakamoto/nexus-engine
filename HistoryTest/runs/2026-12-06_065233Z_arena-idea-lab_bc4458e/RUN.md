# 2026-12-06_065233Z_arena-idea-lab_bc4458e — Arena ideas lab L11: base + delta (task vectors) on SmolLM2-135M base vs Instruct

- **Date (UTC) / duration:** 2026-12-06T06:52:33Z / 43.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bc4458e6ccbe9445e251978ae5a1308350bb4dbb / not recorded
- **Area / components under test:** arena-idea-lab (eval test)
- **Machine:** cloud container

## What was tested and why

Tests arena R5 same-base delta factorization / task-vector pools: exact delta storage and low-rank deltas end to end

## How it was run

scripts/real/task_vector_lab.py; base model.safetensors sha256 80521b40281d6ce74e35c9282c22539e75aa0ac8578892b2a59955ef78d55da1 (HuggingFaceTB/SmolLM2-135M), tuned = SmolLM2-135M-Instruct; 512 tokens of prose.txt and decoder.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 43.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bc4458e6ccbe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/texts.sha256`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_065233Z_arena-idea-lab_bc4458e`
