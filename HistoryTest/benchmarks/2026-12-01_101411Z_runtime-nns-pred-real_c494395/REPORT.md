# 2026-12-01_101411Z_runtime-nns-pred-real_c494395 - NNS-5 low-rank neuron predictor on Qwen2.5 0.5B (negative)

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T10:14:11Z
- **Machine:** cloud container
- **Commit / branch:** c4943953e159379e8aa30e096e41e7856bf3eb67 / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_101411Z_runtime-nns-pred-real_c494395](../../runs/2026-12-01_101411Z_runtime-nns-pred-real_c494395/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 19.650 ppl 82.7 ms/token; sffn 0.75 20.105 / 77.6; sffn 0.5 29.497 / 72.6; low-rank 0.9 30.631 / 109.0; 0.75 79.717 / 97.3; 0.5 667.8 / 89.9; 0.35 2713 / 84.2. The low-rank predictor ranks neurons badly and its cost makes it slower than dense.

passed 1, failed 0, skipped not counted.

## What was measured and why

Whether a training-free rank-64 copy of gate_proj and up_proj can pick which FFN neurons to compute (Deja Vu-style contextual sparsity) as well as sffn.

## Setup

Uncommitted working tree on c4943953. The rows labelled pred= in this log are the LOW-RANK predictor, which was renamed lpred= before commit; pred= now means the gate-guided mode. NEXUS_NNS_MODEL=qwen05-q8.nexus NEXUS_NNS_SETTINGS=off,sffn=0.75,sffn=0.5,pred=0.9,pred=0.75,pred=0.5,pred=0.35 cargo test --release -p nexus-runtime --test nns_gate real_model_gate_quality_and_speed -- --nocapture; built-in 199-token passage; 4 vCPU.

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
| ms_per_token | 82.7 | ms/token | RUN.md | off 19.650 ppl 82.7 ms/token; sffn 0.75 20.105 / 77.6; sffn 0.5 29.497 / 72.6; low-rank 0.9 30.631 / 109.0; 0.75 79.717 / 97.3; 0.5 667.8 / 89.9; 0.35 2713 / 84.2. The low-rank predictor ranks neurons |
| ms_per_token | 82.8 | ms/token | logs/pred-qwen05.log | off: ppl   19.650  agree 1.000    82.75 ms/tok  skipped 0.000 |
| ms_per_token | 77.6 | ms/token | logs/pred-qwen05.log | sffn=0.75: ppl   20.105  agree 0.915    77.61 ms/tok  skipped 0.250 |
| ms_per_token | 72.6 | ms/token | logs/pred-qwen05.log | sffn=0.5: ppl   29.497  agree 0.734    72.64 ms/tok  skipped 0.500 |
| ms_per_token | 109.0 | ms/token | logs/pred-qwen05.log | pred=0.9: ppl   30.631  agree 0.678   109.01 ms/tok  skipped 0.000 |
| ms_per_token | 97.3 | ms/token | logs/pred-qwen05.log | pred=0.75: ppl   79.717  agree 0.422    97.34 ms/tok  skipped 0.000 |
| ms_per_token | 89.9 | ms/token | logs/pred-qwen05.log | pred=0.5: ppl  667.771  agree 0.181    89.90 ms/tok  skipped 0.000 |
| ms_per_token | 84.2 | ms/token | logs/pred-qwen05.log | pred=0.35: ppl 2713.452  agree 0.055    84.16 ms/tok  skipped 0.000 |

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
| `run/RUN.md` | 2225 | `1288bd68f313bb86` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 140 | `4c7a0514b48e72b3` |
| `run/logs/pred-qwen05.log` | 2678 | `277902471060a11d` |
| `run/results/summary.txt` | 276 | `30623942eef61328` |

## How to reproduce

Check out commit `c4943953e159` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_101411Z_runtime-nns-pred-real_c494395`
