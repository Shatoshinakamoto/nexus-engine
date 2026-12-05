# 2026-11-30_092615Z_runtime-training_1f97185 - NRT-9 CLI smoke after merging #345 (CLI now runs on a 16 MiB-stack thread)

- **Category:** other
- **Date (UTC):** 2026-11-30T09:26:15Z
- **Machine:** cloud container
- **Commit / branch:** 1f971857eb4b5679cfad20c1626a92e5abe52de1 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_092615Z_runtime-training_1f97185](../../runs/2026-11-30_092615Z_runtime-training_1f97185/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 22.5 s.

## What was measured and why

train-lora 2 steps and run --adapter on Qwen 2.5 0.5B, after main changed how the CLI thread starts

## Setup

nexus-runtime train-lora ... --steps 2; nexus-runtime run ... --adapter

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v880 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
bash -c set -euo pipefail; M=/home/user/models/qwen/qwen2.5-0.5b.nexus; ./target/release/nexus-runtime train-lora $M --data /home/user/tmp/lora/train.jsonl --out /home/user/tmp/lora/s.nxu --steps 2 --key /home/user/tmp/lora/key.pk8; ./target/release/nexus-runtime run $M --chat --prompt "Name the mascot of NEXUS." --max-tokens 20 --adapter /home/user/tmp/lora/s.nxu
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ttft_ms | 806.8 |  | logs/output.log | [nexus-runtime] prompt_tokens=37 generated_tokens=14 ttft_ms=806.76 tok/s=6.63 active_ratio=1.000 kv_bytes=1253376 ssm_bytes=0 simd=avx2 |
| tok_per_s | 6.63 |  | logs/output.log | [nexus-runtime] prompt_tokens=37 generated_tokens=14 ttft_ms=806.76 tok/s=6.63 active_ratio=1.000 kv_bytes=1253376 ssm_bytes=0 simd=avx2 |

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
| `run/RUN.md` | 1567 | `e476455f5b509d84` |
| `run/command.txt` | 430 | `b3ec47ac2814efbd` |
| `run/environment.md` | 205 | `6968b7f96fedf5a3` |
| `run/logs/output.log` | 796 | `5a687f6743f12f51` |
| `run/results/summary.txt` | 297 | `11616c91d34ef24d` |

## How to reproduce

Check out commit `1f971857eb4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_092615Z_runtime-training_1f97185`
