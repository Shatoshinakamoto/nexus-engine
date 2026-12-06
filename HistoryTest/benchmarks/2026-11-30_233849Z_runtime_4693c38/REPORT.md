# 2026-11-30_233849Z_runtime_4693c38 - NNS-1b real model: input-major sparse FFN on Qwen2.5 0.5B Instruct Q8_0

- **Category:** quality-speed
- **Date (UTC):** 2026-11-30T23:38:49Z
- **Machine:** cloud container
- **Commit / branch:** 4693c38b3dd7bbcdd1517fa4c7efa0fea608ce70 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_233849Z_runtime_4693c38](../../runs/2026-11-30_233849Z_runtime_4693c38/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 220.0 s.

## What was measured and why

Quality and speed of the NNS-1b input-major sparse FFN modes (sdown, sffn) next to the NNS-1 modes, plus a projection-level timing of the dense kernel versus the sparse kernel. Native NEXUS run.

## Setup

Same model and passage as run 2026-11-30_224743Z (GGUF and .nexus sha256: ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e 85ff72bc960420c7119a57da276f6eaffbf111e3a48fb5d7788952e9dbd7c757 ). Tests real_model_gate_quality_and_speed (16 settings) and real_model_projection_microbench (layer 0 down_proj and gate_proj, 300 reps, 4 threads), plus the synthetic tests. 4 vCPU cloud container.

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
cargo test --release -p nexus-runtime --test nns_gate -- --nocapture --test-threads=1
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 83.9 | ms/token | logs/output.log | test real_model_gate_quality_and_speed ...        off: ppl   19.650  agree 1.000    83.90 ms/tok  skipped 0.000 |
| ms_per_token | 76.4 | ms/token | logs/output.log | keep=0.9: ppl   21.882  agree 0.879    76.37 ms/tok  skipped 0.099 |
| ms_per_token | 58 | ms/token | logs/output.log | keep=0.75: ppl   31.643  agree 0.779    58.05 ms/tok  skipped 0.250 |
| ms_per_token | 60.6 | ms/token | logs/output.log | keep=0.5: ppl  157.621  agree 0.437    60.59 ms/tok  skipped 0.500 |
| ms_per_token | 59.9 | ms/token | logs/output.log | tau=0.1: ppl   19.764  agree 0.990    59.91 ms/tok  skipped 0.040 |
| ms_per_token | 56.5 | ms/token | logs/output.log | tau=0.3: ppl   21.332  agree 0.884    56.50 ms/tok  skipped 0.077 |
| ms_per_token | 62.6 | ms/token | logs/output.log | ekeep=0.75: ppl   19.817  agree 0.970    62.58 ms/tok  skipped 0.250 |
| ms_per_token | 56 | ms/token | logs/output.log | ekeep=0.5: ppl   19.689  agree 0.879    55.99 ms/tok  skipped 0.500 |
| ms_per_token | 59.5 | ms/token | logs/output.log | ekeep=0.35: ppl   21.866  agree 0.854    59.47 ms/tok  skipped 0.650 |
| ms_per_token | 60.8 | ms/token | logs/output.log | sdown=1: ppl   19.694  agree 0.970    60.75 ms/tok  skipped 0.000 |
| ms_per_token | 58.2 | ms/token | logs/output.log | sdown=0.6: ppl   20.152  agree 0.910    58.22 ms/tok  skipped 0.400 |
| ms_per_token | 60.6 | ms/token | logs/output.log | sdown=0.5: ppl   20.087  agree 0.859    60.63 ms/tok  skipped 0.500 |
| ms_per_token | 59.9 | ms/token | logs/output.log | sdown=0.4: ppl   21.369  agree 0.834    59.94 ms/tok  skipped 0.600 |
| ms_per_token | 57.9 | ms/token | logs/output.log | sffn=0.75: ppl   20.105  agree 0.915    57.92 ms/tok  skipped 0.250 |
| ms_per_token | 55.8 | ms/token | logs/output.log | sffn=0.6: ppl   22.751  agree 0.824    55.78 ms/tok  skipped 0.400 |
| ms_per_token | 56.8 | ms/token | logs/output.log | sffn=0.5: ppl   29.497  agree 0.734    56.79 ms/tok  skipped 0.500 |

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
| `run/RUN.md` | 1955 | `240aca8ef022ee50` |
| `run/command.txt` | 149 | `e1003ed7843f033b` |
| `run/environment.md` | 196 | `7c59697ebaeda4a4` |
| `run/logs/output.log` | 7384 | `e2b26ae89ffd8865` |
| `run/results/summary.txt` | 249 | `8da73fac893daceb` |

## How to reproduce

NEXUS_NNS_MODEL=qwen05-q8.nexus cargo test --release -p nexus-runtime --test nns_gate -- --nocapture --test-threads=1

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_233849Z_runtime_4693c38`
