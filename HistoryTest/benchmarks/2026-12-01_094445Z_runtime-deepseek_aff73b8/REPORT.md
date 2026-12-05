# 2026-12-01_094445Z_runtime-deepseek_aff73b8 - DeepSeek-Coder-V2-Lite prefill speed, first run (archived late)

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-01T09:44:45Z
- **Machine:** cloud container
- **Commit / branch:** aff73b8 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_094445Z_runtime-deepseek_aff73b8](../../runs/2026-12-01_094445Z_runtime-deepseek_aff73b8/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

1 passed. 59 tokens: token by token 32.82 s (0.556 s/token), batched 13.52 s (0.229 s/token), 2.4x. Logits bit-identical.

passed 1, failed 0, skipped not counted; duration 401.0 s.

## What was measured and why

Time to first logits for a 59-token prompt on the whole DeepSeek-Coder-V2-Lite .nexus, token by token versus batched MLA prefill; the two must agree bit for bit.

## Setup

NEXUS_REAL_DEEPSEEK_FULL=<models>/deepseek/dsc-v2-lite.nexus cargo test --release -q -p nexus-runtime --test batched_mla_moe real_deepseek_prefill_speed -- --nocapture (started 09:44Z, finished 09:51Z, before the 095915Z run of the same test).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
cargo test --release -q -p nexus-runtime --test batched_mla_moe real_deepseek_prefill_speed -- --nocapture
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
| `run/NOTES.md` | 220 | `9870395651cadc78` |
| `run/RUN.md` | 1939 | `595432af105cd192` |
| `run/command.txt` | 107 | `ed60237a8007e3c5` |
| `run/environment.md` | 135 | `db61723a2cea801a` |
| `run/logs/lite_prefill_0944.log` | 328 | `bdba38eb2fea0f73` |
| `run/results/summary.txt` | 231 | `5b0db3cbc3125742` |

## How to reproduce

Check out commit `aff73b8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_094445Z_runtime-deepseek_aff73b8`
