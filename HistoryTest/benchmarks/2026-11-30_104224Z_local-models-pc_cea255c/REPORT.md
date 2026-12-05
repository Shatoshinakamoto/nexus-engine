# 2026-11-30_104224Z_local-models-pc_cea255c - Owner's PC: new gpt-oss:20b pull and the families fixed in PR 333

- **Category:** token-speed
- **Date (UTC):** 2026-11-30T10:42:24Z
- **Machine:** user PC (Windows)
- **Commit / branch:** cea255c0 / not recorded
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-11-30_104224Z_local-models-pc_cea255c](../../runs/2026-11-30_104224Z_local-models-pc_cea255c/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

30 checks, 7 failed. Pass: gpt-oss:20b new pull (Paris), qwen3-vl (coherent thinking, cut at 32 tokens), granite-code (Paris), LM Studio gemma-3-4b (Paris). Expected refusals: laya (modern-bert), embeddinggemma and qwen3-embedding (chat refused: embedding model), qwen3.5-rana (Gated DeltaNet), gpt-oss:latest old blob (re-pull). gemma-3-4b compiled twice: byte-identical (SHA-256 DAA30824...), both answer Paris.

passed 23, failed 7, skipped not counted.

## What was measured and why

After PR 333: the fresh Ollama gpt-oss:20b (llama.cpp layout), vision-language models converted as text, Granite Code biases, the new refusals (embedding, Qwen3.5, legacy gptoss), and the gemma-3-4b .nxm digest failure from the previous run.

## Setup

ollama pull gpt-oss:20b (owner's request); live_local_models.py with --convert/--name for 11 models, q8_0 nxm-v2 convert job then one chat each in nexus-runtime; nexus-ollama compile of gemma-3-4b twice to compare hashes. Raw lines on the PC at A:\nexus-tests\run5-stdout.txt; results/pc-report.md is the summary sent back.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| time_to_first_token | 6538 | ms | results/pc-report.md | - nexus-runtime run --chat --json: a.nxm gave "Paris" (exit 0, ttft 6538 ms, 15.5 s total); b.nxm gave "Paris" (exit 0, ttft 6121 ms, 13.6 s total). No stderr. |
| time_to_first_token | 6121 | ms | results/pc-report.md | - nexus-runtime run --chat --json: a.nxm gave "Paris" (exit 0, ttft 6538 ms, 15.5 s total); b.nxm gave "Paris" (exit 0, ttft 6121 ms, 13.6 s total). No stderr. |
| read_throughput | 0.4 | MB/s | results/pc-report.md | - A: writes were 0 to 0.4 MB/s at idle. |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

gemma3:12b chat: matvec shape mismatch for token_embd (W rows 262144, vocab 262145). ministral-3:14b chat: payload digest mismatch after a completed convert job (intermittent; previous run hit gemma-3-4b). gpt-oss:20b answer correct but generation does not stop at end of turn.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2662 | `4eba4f7e654fdba6` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 136 | `b9048eabbba9e8d4` |
| `run/results/pc-report.md` | 6713 | `62250a4c865c4c72` |
| `run/results/summary.txt` | 239 | `f725b93727235c94` |

## How to reproduce

Check out commit `cea255c0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_104224Z_local-models-pc_cea255c`
