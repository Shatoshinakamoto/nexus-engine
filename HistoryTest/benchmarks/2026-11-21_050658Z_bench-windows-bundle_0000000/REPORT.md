# 2026-11-21_050658Z_bench-windows-bundle_0000000 - Windows validation follow-up bundle: CPU native chat speed and disk use (backfilled from the 2026-11-21 report)

- **Category:** token-speed
- **Date (UTC):** 2026-11-21T05:06:58Z
- **Machine:** user PC (Windows)
- **Commit / branch:** 0000000 / not recorded
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-11-21_050658Z_bench-windows-bundle_0000000](../../runs/2026-11-21_050658Z_bench-windows-bundle_0000000/RUN.md)
- **Entry made:** 2026-12-02T06:30:56Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Output-token/total rates: Llama about 0.160 to 1.565 tokens/s (first sample 4.50 to 6.25 s); Codestral 0.037 to 0.309 (49.56 to 81.45 s); Qwen 0.066 to 0.720 (10.38 to 15.15 s). Free disk 625.79 GB at start against 696.00 GB in the previous bundle (70.21 GB less, retained converted files). Gemma's converted file SHA-256 changed with equal size and source digest.

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Second Windows bundle before HistoryTest existed; compared with the first bundle.

## Setup

Same bundle scripts and models as 2026-11-20.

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
| tokens_per_s | 1.56 | tok/s | RUN.md | Output-token/total rates: Llama about 0.160 to 1.565 tokens/s (first sample 4.50 to 6.25 s); Codestral 0.037 to 0.309 (49.56 to 81.45 s); Qwen 0.066 to 0.720 (10.38 to 15.15 s). Free disk 625.79 GB at |
| tokens_per_s | 1.56 | tok/s | results/src.AXgq/20261121-050658-validation-followup.md | - For successful native-chat cases in this bundle, internal output-token/total rates range ~0.160–1.565 tokens/s for Llama, ~0.037–0.309 for Codestral, and ~0.066–0.720 for Qwen; internal first-sample |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Single examples across different prompts; raw bundle not committed.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 317 | `e170839b856b3861` |
| `run/RUN.md` | 1968 | `d06116ae38dd8d0b` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 141 | `583eaec1ae57d57e` |
| `run/results/src.AXgq/20261121-050658-validation-followup.md` | 19620 | `5665977f44a0a3d9` |
| `run/results/summary.txt` | 283 | `47632a116d0b3aeb` |

## How to reproduce

Run the Windows bundle in scripts/windows/README.md.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-21_050658Z_bench-windows-bundle_0000000`
