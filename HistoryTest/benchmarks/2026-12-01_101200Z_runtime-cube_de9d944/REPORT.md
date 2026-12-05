# 2026-12-01_101200Z_runtime-cube_de9d944 - RCR-3 real models: batched pass bit-identical, MoE tokens/s

- **Category:** token-speed
- **Date (UTC):** 2026-12-01T10:12:00Z
- **Machine:** cloud container
- **Commit / branch:** de9d9445b928398eeafd37a9ac27f14f879a5db6 / claude/project-thread-60hfpv
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_101200Z_runtime-cube_de9d944](../../runs/2026-12-01_101200Z_runtime-cube_de9d944/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Bit-identical logits on every item: granitemoe 22/22, gemma2 25/25, qwen2 21/21. Granite 3 MoE tokens/s serial -> whole batched pass: 4 sessions 7.03 -> 12.56 (1.8x), 8: 7.09 -> 15.86 (2.2x), 16: 7.33 -> 21.98 (3.0x); same generated ids per session count. Before this change MoE and Gemma/Granite models fell back to serial inside the batch.

passed 7, failed 0, skipped not counted.

## What was measured and why

Real-weight check of RCR-3 part 1: Granite 3 MoE 1B (granite3-moe:1b, Ollama blob sha256 6bd48eb2b42c83802e8b07a4a8d74cb15b641cf083d7d56f32974b27d64a3ac9, GGUF loaded directly), Gemma 2 2B (gemma2:2b, blob sha256 7462734796d67c40ecec2ca98eddf970e171dbb6b370e43fd633ee75b69abe1b, GGUF direct) and Qwen 2.5 0.5B q8_0 .nexus: four real prompts in one batched pass vs token by token; then cube_bench serial vs whole batched pass on Granite 3 MoE with 4/8/16 sessions x 16 tokens.

## Setup

NEXUS_REAL_BATCH_MODELS=<paths> cargo test --release -p nexus-runtime --test cube_moe_batch real_models -- --nocapture; target/release/examples/cube_bench <granite-moe.gguf> serial|whole N 16. 4 vCPU cloud container, nothing else running during the bench.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_second | 7.03 |  | results/moe_bench.jsonl | tokens_per_second |
| tokens_per_second | 12.6 |  | results/moe_bench.jsonl | tokens_per_second |
| tokens_per_second | 7.09 |  | results/moe_bench.jsonl | tokens_per_second |
| tokens_per_second | 15.9 |  | results/moe_bench.jsonl | tokens_per_second |
| tokens_per_second | 7.33 |  | results/moe_bench.jsonl | tokens_per_second |
| tokens_per_second | 22 |  | results/moe_bench.jsonl | tokens_per_second |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2442 | `b92ff21fa232b0df` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 131 | `519a82c28219294b` |
| `run/logs/real_ident.log` | 293 | `f83a306f9620331a` |
| `run/results/moe_bench.jsonl` | 1241 | `2ed378432b40adc5` |
| `run/results/summary.txt` | 267 | `8a4fddc2fbacd660` |

## How to reproduce

See how; models fetched from registry.ollama.ai/v2/library/<name>/blobs/<digest> and checked against the digests above.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_101200Z_runtime-cube_de9d944`
