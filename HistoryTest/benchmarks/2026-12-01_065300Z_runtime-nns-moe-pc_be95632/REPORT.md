# 2026-12-01_065300Z_runtime-nns-moe-pc_be95632 - NNS-2 / NNS-3 on Qwen3-Coder-30B-A3B (owner's PC)

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T06:53:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** be956323f9536c12fb0ec7bc52fc64e0cb0e1803 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_065300Z_runtime-nns-moe-pc_be95632](../../runs/2026-12-01_065300Z_runtime-nns-moe-pc_be95632/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 13.33 ppl, 1247 ms/token, 6.25 % experts (8 of 128); mass 0.9: 12.52, 1052 ms, 5.4 %; 0.8: 12.95, 747 ms (-40 %), 4.5 %; 0.7: 14.48 (+8.6 %), 592 ms (-53 %), 3.7 %. sdown=0.5: 13.11, 979 ms (-22 %); sffn 0.75/0.6/0.5: 13.53/13.17/13.50, no speed-up; copies reached the 6 GiB cap.

passed 1, failed 0, skipped 0; duration 3115.0 s.

## What was measured and why

Gate inside MoE experts (NNS-2) and expert mass (NNS-3) on a model whose time is dominated by experts (128 experts, top-8).

## Setup

Owner's PC (Ryzen 9 5900X, 96 GiB, Windows 11), detached worktree and target on A:. Ollama GGUF loaded directly (Q4_K_M class, 18.6 GB). 199-token passage, one pass per row, gated rows warmed once.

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
| ms_per_token | 1247 | ms/token | RUN.md | off 13.33 ppl, 1247 ms/token, 6.25 % experts (8 of 128); mass 0.9: 12.52, 1052 ms, 5.4 %; 0.8: 12.95, 747 ms (-40 %), 4.5 %; 0.7: 14.48 (+8.6 %), 592 ms (-53 %), 3.7 %. sdown=0.5: 13.11, 979 ms (-22 % |
| ms_per_token | 1247.3 | ms/token | logs/pc_qwen3.log | off: ppl 13.330  1247.3 ms/token  copies 0 MiB |
| ms_per_token | 1277.8 | ms/token | logs/pc_qwen3.log | sffn=0.75: ppl 13.527  1277.8 ms/token  copies 6143 MiB |
| ms_per_token | 1229.4 | ms/token | logs/pc_qwen3.log | sffn=0.6: ppl 13.171  1229.4 ms/token  copies 6143 MiB |
| ms_per_token | 1242.2 | ms/token | logs/pc_qwen3.log | sffn=0.5: ppl 13.496  1242.2 ms/token  copies 6143 MiB |
| ms_per_token | 978.8 | ms/token | logs/pc_qwen3.log | sdown=0.5: ppl 13.109  978.8 ms/token  copies 6143 MiB |
| ms_per_token | 1160.1 | ms/token | logs/pc_qwen3.log | mass=0.95: ppl 13.323  1160.1 ms/token  experts run 6.2 % |
| ms_per_token | 1051.9 | ms/token | logs/pc_qwen3.log | mass=0.9: ppl 12.519  1051.9 ms/token  experts run 5.4 % |
| ms_per_token | 747.1 | ms/token | logs/pc_qwen3.log | mass=0.8: ppl 12.953  747.1 ms/token  experts run 4.5 % |
| ms_per_token | 591.8 | ms/token | logs/pc_qwen3.log | mass=0.7: ppl 14.480  591.8 ms/token  experts run 3.7 % |
| ms_per_token | 1247.3 |  | results/pc_qwen3.json | rows[0].ms_per_token |
| ms_per_token | 1277.8 |  | results/pc_qwen3.json | rows[1].ms_per_token |
| ms_per_token | 1229.4 |  | results/pc_qwen3.json | rows[2].ms_per_token |
| ms_per_token | 1242.2 |  | results/pc_qwen3.json | rows[3].ms_per_token |
| ms_per_token | 978.8 |  | results/pc_qwen3.json | rows[4].ms_per_token |
| ms_per_token | 1160.1 |  | results/pc_qwen3.json | rows[5].ms_per_token |
| ms_per_token | 1051.9 |  | results/pc_qwen3.json | rows[6].ms_per_token |
| ms_per_token | 747.1 |  | results/pc_qwen3.json | rows[7].ms_per_token |
| ms_per_token | 591.8 |  | results/pc_qwen3.json | rows[8].ms_per_token |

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
| `run/NOTES.md` | 242 | `a43db26ac4de8805` |
| `run/RUN.md` | 1966 | `03231f18b630d2a3` |
| `run/command.txt` | 77 | `6e99d1ba11363cb0` |
| `run/environment.md` | 139 | `dd1bbc68974c84b9` |
| `run/logs/pc_qwen3.log` | 1186 | `7eba4587c236f114` |
| `run/results/pc_qwen3.json` | 1050 | `0f5b51d628cb95b8` |
| `run/results/summary.txt` | 253 | `bbb4c70b767b6a84` |

## How to reproduce

set NEXUS_NNS_MOE_MODEL=<gguf> && cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_065300Z_runtime-nns-moe-pc_be95632`
