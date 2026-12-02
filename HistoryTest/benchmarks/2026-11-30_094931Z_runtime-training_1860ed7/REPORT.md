# 2026-11-30_094931Z_runtime-training_1860ed7 - NRT-10 slice-swept LoRA training of Qwen 2.5 7B on a 15 GB machine under a 6 GB heap budget

- **Category:** memory
- **Date (UTC):** 2026-11-30T09:49:31Z
- **Machine:** cloud container
- **Commit / branch:** 1860ed72f41965248e76fb7c960e6c2b40beee11 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_094931Z_runtime-training_1860ed7](../../runs/2026-11-30_094931Z_runtime-training_1860ed7/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 1657.2 s.

## What was measured and why

Qwen 2.5 7B q8_0 (.nexus from Ollama qwen2.5:7b) needs about 29 GB as resident f32 weights, twice this machine's RAM. train-lora with --max-resident-mb 6000 must sweep (one layer + LM head at a time), stay under the budget, learn the made-up fact, answer held-out questions natively with run --adapter, keep unrelated knowledge (fixed replay rows), refuse tampered and wrong-base updates

## Setup

python3 -I tests/real/runtime/test_lora_real.py with NEXUS_TRAIN_MODEL=qwen2.5-7b.nexus NEXUS_TRAIN_MAX_RESIDENT_MB=6000 NEXUS_TRAIN_REPLAY_SOURCE=fixed NEXUS_TRAIN_STEPS=10 NEXUS_TRAIN_BATCH=4

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v880 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18
- **NEXUS_TRAIN_MODEL:** /home/user/models/qwen/qwen2.5-7b.nexus
- **NEXUS_TRAIN_MAX_RESIDENT_MB:** 6000
- **NEXUS_TRAIN_REPLAY_SOURCE:** fixed
- **NEXUS_TRAIN_STEPS:** 10
- **NEXUS_TRAIN_BATCH:** 4
- **NEXUS_TRAIN_OTHER_MODEL:** /home/user/models/qwen/qwen2.5-0.5b.nexus

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
env NEXUS_TRAIN_MODEL=/home/user/models/qwen/qwen2.5-7b.nexus NEXUS_TRAIN_MAX_RESIDENT_MB=6000 NEXUS_TRAIN_REPLAY_SOURCE=fixed NEXUS_TRAIN_STEPS=10 NEXUS_TRAIN_BATCH=4 NEXUS_TRAIN_OTHER_MODEL=/home/user/models/qwen/qwen2.5-0.5b.nexus python3 -I tests/real/runtime/test_lora_real.py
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
| `run/RUN.md` | 2003 | `f714bd538b4b5a93` |
| `run/command.txt` | 345 | `844be4ec52f611a7` |
| `run/environment.md` | 477 | `a0d5c38834b0136d` |
| `run/logs/output.log` | 3379 | `df20eca8af3abffc` |
| `run/results/summary.txt` | 259 | `03c7c0ddd923af69` |

## How to reproduce

Check out commit `1860ed72f419` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_094931Z_runtime-training_1860ed7`
