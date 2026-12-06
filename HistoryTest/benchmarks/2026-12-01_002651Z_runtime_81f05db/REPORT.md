# 2026-12-01_002651Z_runtime_81f05db - NNS-1c real model: per-layer calibrated gate on Qwen2.5 0.5B

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T00:26:51Z
- **Machine:** cloud container
- **Commit / branch:** 81f05db12255dc44e917faf4e78c2c9747330bc6 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_002651Z_runtime_81f05db](../../runs/2026-12-01_002651Z_runtime_81f05db/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 158.4 s.

## What was measured and why

Does a per-layer keep fraction, calibrated so each projection output changes by at most eps, beat one keep fraction for every layer? Native run.

## Setup

Calibrate on a fixed 170-token text (CALIBRATION in tests/nns_gate.rs), 90th percentile per layer, output-error criterion on gate_proj (FFN input) and down_proj (intermediate); measure on the fixed 199-token PASSAGE. Model sha256 (GGUF, .nexus): ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e 85ff72bc960420c7119a57da276f6eaffbf111e3a48fb5d7788952e9dbd7c757 .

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
| ms_per_token | 66.3 | ms/token | logs/output.log | off: ppl   19.650    66.34 ms/tok |
| ms_per_token | 61.4 | ms/token | logs/output.log | eps=0.1  : ppl   23.017  agree 0.854    61.44 ms/tok  speedup 1.080  mean keep in 0.650 down 0.621  calib 35.9s |
| ms_per_token | 74.1 | ms/token | logs/output.log | eps=0.2  : ppl   39.753  agree 0.593    74.09 ms/tok  speedup 0.895  mean keep in 0.433 down 0.450  calib 33.0s |
| ms_per_token | 63.8 | ms/token | logs/output.log | eps=0.3  : ppl  340.846  agree 0.302    63.81 ms/tok  speedup 1.040  mean keep in 0.292 down 0.342  calib 28.4s |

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
| `run/RUN.md` | 1899 | `67f701bd26a076fa` |
| `run/command.txt` | 154 | `3a4d8bea3f87a7b7` |
| `run/environment.md` | 196 | `a707d22304dc013a` |
| `run/logs/output.log` | 1845 | `3ce4a8ca3ebf7469` |
| `run/results/summary.txt` | 249 | `8d023800b30686d7` |

## How to reproduce

NEXUS_NNS_EPS=0.1,0.2,0.3 NEXUS_NNS_MODEL=qwen05-q8.nexus cargo test --release -p nexus-runtime --test nns_gate real_model_calibrated -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_002651Z_runtime_81f05db`
