# 2026-12-22_161330Z_bench_9d09f01 — Escalation in nexus-runtime decide: built binaries, tiny models, and two real models (Qwen2.5 0.5B and 1.5B) with timing

- **Date (UTC) / duration:** 2026-12-22T16:13:30Z / 401.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9d09f01dfc2cde549dcee6f487be27c50cf68b6b (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

nbs_decide_escalate_check.sh: 6 groups of checks with three tiny models, then 36 real questions (24 ARC-Easy, 12 BoolQ): the 0.5B model alone, the 1.5B model alone, and the 0.5B model asking the one its signed gsm8k score chooses below 0.8. Every line is compared with the plain answers

## How it was run

Optimised nexus-runtime of commit 9d09f01df; temperatures fitted with nxdb on 150 other questions; signed gsm8k results of both models (51 and 72 of 100); nothing else ran on the 4 CPU cores

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 401.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

NEXUS_RUNTIME_BIN=target/release/nexus-runtime NBS_REAL_DIR=<models/, rec/, items.jsonl, temps.json> bash scripts/real/nbs_decide_escalate_check.sh (see docs/commands/nbs-decide-escalate-check.md)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_161330Z_bench_9d09f01`
