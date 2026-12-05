# 2026-11-20_120000Z_bench-windows-bundle_0000000 - Windows validation bundles: CPU native chat speed of four models (backfilled from the 2026-11-20 reports)

- **Category:** token-speed
- **Date (UTC):** 2026-11-20T12:00:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** 0000000 / not recorded
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-11-20_120000Z_bench-windows-bundle_0000000](../../runs/2026-11-20_120000Z_bench-windows-bundle_0000000/RUN.md)
- **Entry made:** 2026-12-02T06:30:55Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Internal output-token/total rates: Llama about 0.159 to 1.556 tokens/s (first sample 4.50 to 6.41 s); Codestral about 0.038 to 0.313 tokens/s (49.36 to 80.18 s); Qwen about 0.067 to 0.715 tokens/s (10.47 to 15.02 s); Gemma no native timing. Rates divide output tokens by a prefill-inclusive total and exclude load and tokenization.

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Owner's Windows PC validation bundles run before HistoryTest existed. Native CPU chat on Llama, Codestral, Qwen and Gemma .nexus conversions; the reports were written from the bundles' logs.

## Setup

Windows 11 bundle scripts (scripts/windows), native chat CLI, one run per model with different prompts and lengths; RX 7900 XT and RX 580 present but GPU not used.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- **machine:** owner's Windows PC (Ryzen 9 5900X, RX 7900 XT + RX 580)

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 1.56 | tok/s | RUN.md | Internal output-token/total rates: Llama about 0.159 to 1.556 tokens/s (first sample 4.50 to 6.41 s); Codestral about 0.038 to 0.313 tokens/s (49.36 to 80.18 s); Qwen about 0.067 to 0.715 tokens/s (10 |
| tokens_per_s | 0.313 | tok/s | RUN.md | ...rates: Llama about 0.159 to 1.556 tokens/s (first sample 4.50 to 6.41 s); Codestral about 0.038 to 0.313 tokens/s (49.36 to 80.18 s); Qwen about 0.067 to 0.715 tokens/s (10.47 to 15.02 s); Gemma no |
| tokens_per_s | 0.715 | tok/s | RUN.md | ...le 4.50 to 6.41 s); Codestral about 0.038 to 0.313 tokens/s (49.36 to 80.18 s); Qwen about 0.067 to 0.715 tokens/s (10.47 to 15.02 s); Gemma no native timing. Rates divide output tokens by a prefil |
| tokens_per_s | 0.313 | tok/s | results/src.1lfw/20261120-validation-audit.md | ...he six prompts Llama showed ~0.159–1.556 generated tokens/s and TTFT ~4.50–6.41 s; Codestral ~0.038–0.313 tokens/s and TTFT ~49.36–80.18 s; Qwen ~0.067–0.715 tokens/s and TTFT ~10.47–15.02 s. These |
| tokens_per_s | 0.715 | tok/s | results/src.1lfw/20261120-validation-audit.md | ...okens/s and TTFT ~4.50–6.41 s; Codestral ~0.038–0.313 tokens/s and TTFT ~49.36–80.18 s; Qwen ~0.067–0.715 tokens/s and TTFT ~10.47–15.02 s. These are single trials with different prompts and output |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Not a fair ranking: single runs, different prompts and output lengths, timing definitions not user-visible TTFT. Raw bundle logs were not committed (privacy); only the written reports exist.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 317 | `70dceb2255800eac` |
| `run/RUN.md` | 2455 | `4c8ffa7933f795b5` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 170 | `e4fce1b02a74a439` |
| `run/results/src.1lfw/20261120-full-log-gpu-format-review.md` | 44006 | `647e196ac4eb98f4` |
| `run/results/src.1lfw/20261120-gpu-timing-source-addendum.md` | 13208 | `619aead45256b3de` |
| `run/results/src.1lfw/20261120-validation-audit.md` | 36059 | `9b11c8d89d76b704` |
| `run/results/summary.txt` | 304 | `051a3fc6fde97e1c` |

## How to reproduce

Run the Windows bundle in scripts/windows/README.md on the same models.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-20_120000Z_bench-windows-bundle_0000000`
