# 2026-12-01_095915Z_runtime-deepseek_aff73b8 - Batched DeepSeek/MoE prefill: bit-identity and real DeepSeek-Coder-V2-Lite prefill speed

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-01T09:59:15Z
- **Machine:** cloud container
- **Commit / branch:** aff73b87d3929335481dd6df93643779fbd2d1ac / claude/project-thread-hn5ooy
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_095915Z_runtime-deepseek_aff73b8](../../runs/2026-12-01_095915Z_runtime-deepseek_aff73b8/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 68.7 s.

## What was measured and why

tests/batched_mla_moe.rs: batched forward equals forward_token bit for bit on synthetic DeepSeek-V2/V3 (F16, Q8_0, one and two chunks), several sequences per batch, a directly loaded packed MoE GGUF, the fallback under expert-mass trim, the real Lite 2-layer cut; and prefill speed on the whole DeepSeek-Coder-V2-Lite 16B q8 .nexus (59-token prompt), token by token vs batched.

## Setup

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v1045 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18
- **NEXUS_REAL_DEEPSEEK_MODEL:** <DeepSeek-Coder-V2-Lite first-two-blocks .nexus>
- **NEXUS_REAL_DEEPSEEK_FULL:** <DeepSeek-Coder-V2-Lite .nexus>

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
cargo test --release -p nexus-runtime --test batched_mla_moe -- --nocapture --test-threads 1
```

## Key measurements

No numbers were found automatically; read the summary above and the raw data.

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
| `run/RUN.md` | 1866 | `ca93577c49b7d4d6` |
| `run/command.txt` | 156 | `ab78f129ce6d5510` |
| `run/environment.md` | 352 | `540d805109591029` |
| `run/logs/output.log` | 875 | `35d0af35668a5446` |
| `run/results/summary.txt` | 257 | `5c9cd70166a65d52` |

## How to reproduce

Check out commit `aff73b87d392` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_095915Z_runtime-deepseek_aff73b8`
