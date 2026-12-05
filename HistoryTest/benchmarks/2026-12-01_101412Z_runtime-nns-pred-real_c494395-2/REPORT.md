# 2026-12-01_101412Z_runtime-nns-pred-real_c494395-2 - NNS-5 gate-guided neurons (pred) on Phi-4-mini

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T10:14:12Z
- **Machine:** cloud container
- **Commit / branch:** c4943953e159379e8aa30e096e41e7856bf3eb67 / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_101412Z_runtime-nns-pred-real_c494395-2](../../runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395-2/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 13.792 / 518.8 ms; sffn 0.75 14.798 (+7.3 %) / 464.3 (-10.5 %); sffn 0.6 15.891 / 410.2; pred 0.75 14.373 (+4.2 %) / 474.9 (-8.5 %); pred 0.6 16.068 / 444.9; pred 0.5 18.011 / 446.4.

passed 1, failed 0, skipped not counted.

## What was measured and why

Gate-guided neuron skipping against sffn on a 3.8B dense model.

## Setup

Uncommitted working tree on c4943953. NEXUS_NNS_MODEL=phi4mini-q8.nexus NEXUS_NNS_SETTINGS=off,sffn=0.75,sffn=0.6,pred=0.75,pred=0.6,pred=0.5 cargo test --release -p nexus-runtime --test nns_gate real_model_gate_quality_and_speed -- --nocapture; 4 vCPU.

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
| ms_per_token | 518.8 | ms/token | logs/pred-phi4-summary.log | off: ppl   13.792  agree 1.000   518.76 ms/tok  skipped 0.000 |
| ms_per_token | 464.2 | ms/token | logs/pred-phi4-summary.log | sffn=0.75: ppl   14.798  agree 0.910   464.25 ms/tok  skipped 0.250 |
| ms_per_token | 410.2 | ms/token | logs/pred-phi4-summary.log | sffn=0.6: ppl   15.891  agree 0.774   410.23 ms/tok  skipped 0.400 |
| ms_per_token | 474.9 | ms/token | logs/pred-phi4-summary.log | pred=0.75: ppl   14.373  agree 0.930   474.88 ms/tok  skipped 0.000 |
| ms_per_token | 444.9 | ms/token | logs/pred-phi4-summary.log | pred=0.6: ppl   16.068  agree 0.824   444.86 ms/tok  skipped 0.000 |
| ms_per_token | 446.4 | ms/token | logs/pred-phi4-summary.log | pred=0.5: ppl   18.011  agree 0.704   446.39 ms/tok  skipped 0.000 |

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
| `run/RUN.md` | 1895 | `e99d45e874f1be58` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 142 | `12c132088d2884c1` |
| `run/logs/pred-phi4-summary.log` | 443 | `4135a61d9dd0f098` |
| `run/results/summary.txt` | 278 | `4d5f6042450fdba7` |

## How to reproduce

Check out commit `c4943953e159` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_101412Z_runtime-nns-pred-real_c494395-2`
