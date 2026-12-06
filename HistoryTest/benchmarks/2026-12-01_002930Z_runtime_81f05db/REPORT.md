# 2026-12-01_002930Z_runtime_81f05db - NNS-1c real model: per-layer calibrated gate on Phi-4-mini 3.8B

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T00:29:30Z
- **Machine:** cloud container
- **Commit / branch:** 81f05db12255dc44e917faf4e78c2c9747330bc6 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_002930Z_runtime_81f05db](../../runs/2026-12-01_002930Z_runtime_81f05db/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 757.8 s.

## What was measured and why

Same calibrated-profile measurement on a larger model, compared with the single-level sdown/sffn results of run 2026-11-30_234358Z.

## Setup

As the Qwen run; model sha256 (GGUF, .nexus): 88c00229914083cd112853aab84ed51b87bdf6b9ce42f532d8c85c7c63b1730a c0428c7e45e46b04b4474e6a30d7e668a6a2768f3b325a2104cc3df0076537c3 .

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
cargo test --release -p nexus-runtime --test nns_gate real_model_calibrated -- --nocapture
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 384.9 | ms/token | logs/output.log | off: ppl   13.792   384.89 ms/tok |
| ms_per_token | 374.5 | ms/token | logs/output.log | eps=0.05 : ppl   14.828  agree 0.879   374.48 ms/tok  speedup 1.028  mean keep in 0.819 down 0.722  calib 234.0s |
| ms_per_token | 411.1 | ms/token | logs/output.log | eps=0.1  : ppl   16.815  agree 0.774   411.10 ms/tok  speedup 0.936  mean keep in 0.700 down 0.569  calib 242.4s |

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
| `run/RUN.md` | 1688 | `719dfa3b98bb4fa5` |
| `run/command.txt` | 154 | `3a4d8bea3f87a7b7` |
| `run/environment.md` | 196 | `10754cf525bc3e06` |
| `run/logs/output.log` | 1403 | `71f5d17cd7024572` |
| `run/results/summary.txt` | 249 | `dee6aa00a6024f94` |

## How to reproduce

NEXUS_NNS_EPS=0.05,0.1 NEXUS_NNS_MODEL=phi4mini-q8.nexus cargo test --release -p nexus-runtime --test nns_gate real_model_calibrated -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_002930Z_runtime_81f05db`
