# 2026-12-01_074500Z_runtime-nns-moe-pc_be95632 - NNS-2 / NNS-3 on gpt-oss-20b (owner's PC)

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T07:45:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** be956323f9536c12fb0ec7bc52fc64e0cb0e1803 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_074500Z_runtime-nns-moe-pc_be95632](../../runs/2026-12-01_074500Z_runtime-nns-moe-pc_be95632/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 12.40 ppl, 363 ms/token, 12.5 % experts; mass 0.8: 13.23 (+6.6 %), 334 ms (-8 %), 10.1 %; 0.7: 13.18, 345 ms, 9.1 %; sffn and sdown: no speed-up (sffn=0.6 307 ms single-pass outlier), +0.8 % to +15 % ppl.

passed 1, failed 0, skipped 0; duration 1164.0 s.

## What was measured and why

Same table on gpt-oss-20b (32 experts, top-4, MXFP4 experts).

## Setup

Owner's PC, detached worktree and target on A:. Ollama GGUF loaded directly (13.8 GB). 199-token passage, one pass per row.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.

### Commands

```
cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 363 | ms/token | RUN.md | off 12.40 ppl, 363 ms/token, 12.5 % experts; mass 0.8: 13.23 (+6.6 %), 334 ms (-8 %), 10.1 %; 0.7: 13.18, 345 ms, 9.1 %; sffn and sdown: no speed-up (sffn=0.6 307 ms single-pass outlier), +0.8 % to +1 |
| ms_per_token | 362.7 | ms/token | logs/pc_gptoss.log | off: ppl 12.402  362.7 ms/token  copies 0 MiB |
| ms_per_token | 387.3 | ms/token | logs/pc_gptoss.log | sffn=0.75: ppl 12.498  387.3 ms/token  copies 6143 MiB |
| ms_per_token | 307.2 | ms/token | logs/pc_gptoss.log | sffn=0.6: ppl 13.523  307.2 ms/token  copies 6143 MiB |
| ms_per_token | 389.2 | ms/token | logs/pc_gptoss.log | sffn=0.5: ppl 14.269  389.2 ms/token  copies 6143 MiB |
| ms_per_token | 381 | ms/token | logs/pc_gptoss.log | sdown=0.5: ppl 13.136  381.0 ms/token  copies 6143 MiB |
| ms_per_token | 373.6 | ms/token | logs/pc_gptoss.log | mass=0.95: ppl 12.419  373.6 ms/token  experts run 12.5 % |
| ms_per_token | 371.3 | ms/token | logs/pc_gptoss.log | mass=0.9: ppl 12.382  371.3 ms/token  experts run 12.4 % |
| ms_per_token | 333.8 | ms/token | logs/pc_gptoss.log | mass=0.8: ppl 13.226  333.8 ms/token  experts run 10.1 % |
| ms_per_token | 344.9 | ms/token | logs/pc_gptoss.log | mass=0.7: ppl 13.177  344.9 ms/token  experts run 9.1 % |
| ms_per_token | 362.7 |  | results/pc_gptoss.json | rows[0].ms_per_token |
| ms_per_token | 387.3 |  | results/pc_gptoss.json | rows[1].ms_per_token |
| ms_per_token | 307.2 |  | results/pc_gptoss.json | rows[2].ms_per_token |
| ms_per_token | 389.2 |  | results/pc_gptoss.json | rows[3].ms_per_token |
| ms_per_token | 381.0 |  | results/pc_gptoss.json | rows[4].ms_per_token |
| ms_per_token | 373.6 |  | results/pc_gptoss.json | rows[5].ms_per_token |
| ms_per_token | 371.3 |  | results/pc_gptoss.json | rows[6].ms_per_token |
| ms_per_token | 333.8 |  | results/pc_gptoss.json | rows[7].ms_per_token |
| ms_per_token | 344.9 |  | results/pc_gptoss.json | rows[8].ms_per_token |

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
| `run/NOTES.md` | 242 | `8289770e76750d22` |
| `run/RUN.md` | 1749 | `b22aeb8885239a27` |
| `run/command.txt` | 77 | `6e99d1ba11363cb0` |
| `run/environment.md` | 139 | `d5e672639fd94699` |
| `run/logs/pc_gptoss.log` | 1313 | `18e527abbf7cdf0c` |
| `run/results/pc_gptoss.json` | 1042 | `d7180fa69d0f8d36` |
| `run/results/summary.txt` | 253 | `0c77a960dd2165dd` |

## How to reproduce

set NEXUS_NNS_MOE_MODEL=<gguf> && cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_074500Z_runtime-nns-moe-pc_be95632`
