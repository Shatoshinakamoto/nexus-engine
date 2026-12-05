# 2026-11-30_223428Z_runtime-cube_088ac04 - RCR-1 layer-slice lattice: sliced/staggered runs vs whole pass

- **Category:** token-speed
- **Date (UTC):** 2026-11-30T22:34:28Z
- **Machine:** cloud container
- **Commit / branch:** 088ac040d560582cfb7b9a025ec5887b1865cc40 / claude/project-thread-60hfpv
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_223428Z_runtime-cube_088ac04](../../runs/2026-11-30_223428Z_runtime-cube_088ac04/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 80, failed 0, skipped 3 (tests); exit code 0; duration 29.7 s.

## What was measured and why

Rubik's Cube runtime RCR-1: cutting the forward pass into layer slices (cube_begin/advance/finish), with sessions staggered across slices, must give bit-identical logits to forward_token / forward_batch for dense, MoE, Mamba and hybrid models; misuse must fail closed. Also re-runs the runtime suites touched by the forward_token / forward_batch refactor.

## Setup

cargo test -p nexus-runtime --test cube_slices --test runtime_integration --test mla_native --test lora_native --test embeddings_native --test vision_native (synthetic deterministic fixtures, no real weights)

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
bash -c cargo test -p nexus-runtime --test cube_slices --test runtime_integration --test mla_native --test lora_native --test embeddings_native --test vision_native 2>&1 | grep -E '^test |test result|Running'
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
| `run/RUN.md` | 1893 | `065a89fdd30ee2f7` |
| `run/command.txt` | 272 | `5ec193fed1b43f00` |
| `run/environment.md` | 201 | `64f4dd6dc9ec549d` |
| `run/logs/output.log` | 6803 | `fd044ee9169eea20` |
| `run/results/summary.txt` | 254 | `cc97fa9e3f2ceb2f` |

## How to reproduce

cargo test -p nexus-runtime --test cube_slices

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_223428Z_runtime-cube_088ac04`
