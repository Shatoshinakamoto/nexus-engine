# 2026-12-21_113259Z_bench_f6e33f8 — NBS-4 wave 1 full runs: Qwen2.5-0.5B-Instruct Q4_K_M on the native runtime

- **Date (UTC) / duration:** 2026-12-21T11:32:59Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f6e33f8c / not recorded
- **Area / components under test:** bench (eval test)
- **Machine:** cloud container

## What was tested and why

Five adapters (GSM8K 100 items, MATH-500 60, BBH 135 across 27 tasks, IFEval 60, MMLU-Pro 60; seeded selection seed 1) zero-shot CoT greedy against nexus-runtime serve; records signed (Ed25519 + ML-DSA-65), verified, scored; usage facts

## How it was run

nbs_adapters.py run per adapter (harness_version 2) -> nexus-bench sign-result --pq -> verify --require-pq -> score --rounds 200 -> block

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

GSM8K 51/100 (Wilson 0.41-0.61; Qwen reports 49.6 %); MATH-500 17/60 (10 no answer, length cutoffs); BBH 29/135 (12 no answer); IFEval 22/60 loose prompt-level; MMLU-Pro 7/60 (12 no answer). T2T type score 92, coverage 0.457, provisional (no Universal Score yet: coverage below 0.6). Tokens/s 27-37 on cpu-cloud.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see docs/commands/nbs-adapters.md; model CID bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/block.md`: result file
- `results/record-bbh.json`: result file
- `results/record-gsm8k.json`: result file
- `results/record-ifeval.json`: result file
- `results/record-math-500.json`: result file
- `results/record-mmlu-pro.json`: result file
- `results/summary-bbh.json`: result file
- `results/summary-gsm8k.json`: result file
- `results/summary-ifeval.json`: result file
- `results/summary-math-500.json`: result file
- `results/summary-mmlu-pro.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_113259Z_bench_f6e33f8`
