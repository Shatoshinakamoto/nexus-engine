# 2026-12-01_101412Z_runtime-nns-pred-real_c494395 - NNS-5 gate-guided neurons (pred) on Qwen2.5 0.5B

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T10:14:12Z
- **Machine:** cloud container
- **Commit / branch:** c4943953e159379e8aa30e096e41e7856bf3eb67 / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_101412Z_runtime-nns-pred-real_c494395](../../runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 19.650 / 81.9 ms; sffn 0.75 20.105 / 68.0; sffn 0.5 29.497 / 67.5; pred 0.75 20.237 / 71.2; pred 0.5 39.960 / 68.4; pred 0.35 139.6; pred 0.25 679.6. No better than sffn on this model.

passed 1, failed 0, skipped not counted.

## What was measured and why

Gate-guided neuron skipping (exact gate_proj ranks neurons; only the top rows of up_proj and columns of down_proj run) against sffn.

## Setup

Uncommitted working tree on c4943953. NEXUS_NNS_MODEL=qwen05-q8.nexus NEXUS_NNS_SETTINGS=off,sffn=0.75,sffn=0.5,pred=0.75,pred=0.5,pred=0.35,pred=0.25 cargo test --release -p nexus-runtime --test nns_gate real_model_gate_quality_and_speed -- --nocapture; 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 81.9 | ms/token | logs/pred2-qwen05.log | off: ppl   19.650  agree 1.000    81.91 ms/tok  skipped 0.000 |
| ms_per_token | 68 | ms/token | logs/pred2-qwen05.log | sffn=0.75: ppl   20.105  agree 0.915    67.99 ms/tok  skipped 0.250 |
| ms_per_token | 67.5 | ms/token | logs/pred2-qwen05.log | sffn=0.5: ppl   29.497  agree 0.734    67.50 ms/tok  skipped 0.500 |
| ms_per_token | 71.2 | ms/token | logs/pred2-qwen05.log | pred=0.75: ppl   20.237  agree 0.864    71.24 ms/tok  skipped 0.000 |
| ms_per_token | 68.4 | ms/token | logs/pred2-qwen05.log | pred=0.5: ppl   39.960  agree 0.643    68.40 ms/tok  skipped 0.000 |
| ms_per_token | 68.6 | ms/token | logs/pred2-qwen05.log | pred=0.35: ppl  139.555  agree 0.397    68.60 ms/tok  skipped 0.000 |
| ms_per_token | 67.4 | ms/token | logs/pred2-qwen05.log | pred=0.25: ppl  679.573  agree 0.226    67.44 ms/tok  skipped 0.000 |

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
| `run/RUN.md` | 1968 | `eddcf2eef36ae17b` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 140 | `0d718bc11a418322` |
| `run/logs/pred2-qwen05.log` | 2760 | `b19c3025eea2aa3d` |
| `run/results/summary.txt` | 276 | `8e73ab2b3ea12640` |

## How to reproduce

Check out commit `c4943953e159` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_101412Z_runtime-nns-pred-real_c494395`
