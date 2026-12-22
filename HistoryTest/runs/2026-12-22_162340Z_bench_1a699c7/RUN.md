# 2026-12-22_162340Z_bench_1a699c7 — Escalation in nexus-runtime decide: built binaries, tiny models, and two real models (Qwen2.5 0.5B and 1.5B) with timing

- **Date (UTC) / duration:** 2026-12-22T16:23:40Z / 417.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a699c7ca21aaadd560100f97b87be9ec1d565b4 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

nbs_decide_escalate_check.sh: 6 groups of checks with three tiny models, then 36 real questions (24 ARC-Easy, 12 BoolQ): the 0.5B model alone, the 1.5B model alone, and the 0.5B model asking the 1.5B model when its fitted confidence is under 0.8. The 1.5B model is chosen by its signed GSM8K score (72 of 100). The computer was otherwise idle.

## How it was run

Optimised nexus-runtime built from commit 9d09f01df (the script is from the next commit, the runtime code is the same), debug builds of the other tools. Real data: two GGUF files, their signed results, 36 questions (SHA-256 d4dc00ecbedea9f85ceb6035656940c884e9c77579da65722d36120c024afd9f), temperatures fitted on 150 other questions.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 417.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NBS_REAL_DIR=<folder with models/, rec/, items.jsonl, temps.json> NBS_REAL_THRESHOLD=0.8 bash scripts/real/nbs_decide_escalate_check.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162340Z_bench_1a699c7`
