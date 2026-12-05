# 2026-12-01_112700Z_runtime-nns-moe-pc_babcc61 - Qwen3-Coder-30B-A3B expert mass over 1,024 WikiText-2 tokens (PC, re-run)

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T11:27:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** babcc61d406d68321015351a203a6a175188145b / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_112700Z_runtime-nns-moe-pc_babcc61](../../runs/2026-12-01_112700Z_runtime-nns-moe-pc_babcc61/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 6.893 ppl 1441 ms/token; mass 0.95 6.872 / 1321 / 6.1 % experts; 0.9 6.870 / 1037 / 5.4 %; 0.8 6.877 / 1219 / 4.5 %; 0.7 6.911 (+0.3 %) / 610 (2.4x faster) / 3.6 %. Test time 6,178 s.

passed 1, failed 0, skipped not counted; duration 6180.0 s.

## What was measured and why

Re-run of the partial 2026-12-01_101500Z run after memory was free: does expert mass 0.8 hold up on 1,024 tokens of a large MoE model.

## Setup

Detached worktree on A: at babcc61d; cargo test --release -p nexus-runtime --test nns_moe real_moe_model_gate_table -- --exact --nocapture with NEXUS_NNS_MOE_MODEL (Qwen3-Coder-30B-A3B GGUF, direct load), NEXUS_NNS_EVAL_FILE (WikiText-2 test, SHA-256 477569f2...), NEXUS_NNS_EVAL_TOKENS=1024, NEXUS_NNS_MOE_ROWS=mass. A first launch with --ignored ran 0 tests (the test is not #[ignore]) and was discarded. Peak commit 66.3 GB of 170.1 GB.

The run was made elsewhere; its raw logs were copied in afterwards.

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
| ms_per_token | 1441 | ms/token | RUN.md | off 6.893 ppl 1441 ms/token; mass 0.95 6.872 / 1321 / 6.1 % experts; 0.9 6.870 / 1037 / 5.4 %; 0.8 6.877 / 1219 / 4.5 %; 0.7 6.911 (+0.3 %) / 610 (2.4x faster) / 3.6 %. Test time 6,178 s. |
| speedup | 2.4 | x | RUN.md | off 6.893 ppl 1441 ms/token; mass 0.95 6.872 / 1321 / 6.1 % experts; 0.9 6.870 / 1037 / 5.4 %; 0.8 6.877 / 1219 / 4.5 %; 0.7 6.911 (+0.3 %) / 610 (2.4x faster) / 3.6 %. Test time 6,178 s. |
| ms_per_token | 1441.1 | ms/token | logs/pc-mass-1024-b.log | off: ppl 6.893  1441.1 ms/token  copies 0 MiB |
| ms_per_token | 1321.2 | ms/token | logs/pc-mass-1024-b.log | mass=0.95: ppl 6.872  1321.2 ms/token  experts run 6.1 % |
| ms_per_token | 1037.2 | ms/token | logs/pc-mass-1024-b.log | mass=0.9: ppl 6.870  1037.2 ms/token  experts run 5.4 % |
| ms_per_token | 1219.3 | ms/token | logs/pc-mass-1024-b.log | mass=0.8: ppl 6.877  1219.3 ms/token  experts run 4.5 % |
| ms_per_token | 609.9 | ms/token | logs/pc-mass-1024-b.log | mass=0.7: ppl 6.911   609.9 ms/token  experts run 3.6 % |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Timings are noisy: another build was compiling on the PC at the start, off was slower than in the earlier run (1257 ms) and 0.8 was slower than 0.9. Perplexity differences under about 0.5 % are within noise for 1,024 tokens.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2378 | `c81ce1ee52d4c9f5` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 139 | `1a876ac0499c6fc2` |
| `run/logs/pc-mass-1024-b.log` | 1051 | `3778beaa836c1d99` |
| `run/results/summary.txt` | 264 | `ae38d46a717faca3` |

## How to reproduce

Check out commit `babcc61d406d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_112700Z_runtime-nns-moe-pc_babcc61`
