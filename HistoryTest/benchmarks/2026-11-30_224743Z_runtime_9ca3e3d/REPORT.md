# 2026-11-30_224743Z_runtime_9ca3e3d - NNS-0/NNS-1 real model: gate quality and speed on Qwen2.5 0.5B Instruct Q8_0

- **Category:** quality-speed
- **Date (UTC):** 2026-11-30T22:47:43Z
- **Machine:** cloud container
- **Commit / branch:** 9ca3e3d21fe73ca580a63a0d25074864c2ebb93b / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_224743Z_runtime_9ca3e3d](../../runs/2026-11-30_224743Z_runtime_9ca3e3d/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 156.5 s.

## What was measured and why

Does the opt-in activation gate (block top-K, relative threshold, and element-level measurement mode) keep quality and save time on a real model? Native NEXUS run, teacher-forced over a fixed 199-token passage.

## Setup

Qwen/Qwen2.5-0.5B-Instruct-GGUF q8_0 (pinned in scripts/real/models.lock.json, fetched with fetch_models.py) compiled with nexus-ollama compile --policy q8_0 to .nexus. GGUF sha256 ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e, .nexus sha256 85ff72bc960420c7119a57da276f6eaffbf111e3a48fb5d7788952e9dbd7c757. Test real_model_gate_quality_and_speed: forward_token per position, perplexity, next-token argmax agreement vs gate off, ms per token, skipped fraction; profile histogram of block energy / mean energy with gate off. 4 vCPU cloud container.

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
cargo test --release -p nexus-runtime --test nns_gate real_model -- --nocapture
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 60.5 | ms/token | logs/output.log | off: ppl   19.650  agree 1.000    60.55 ms/tok  skipped 0.000 |
| ms_per_token | 56 | ms/token | logs/output.log | keep=0.9: ppl   21.882  agree 0.879    55.99 ms/tok  skipped 0.099 |
| ms_per_token | 58.8 | ms/token | logs/output.log | keep=0.75: ppl   31.643  agree 0.779    58.76 ms/tok  skipped 0.250 |
| ms_per_token | 57.2 | ms/token | logs/output.log | keep=0.6: ppl   53.101  agree 0.643    57.18 ms/tok  skipped 0.395 |
| ms_per_token | 58.8 | ms/token | logs/output.log | keep=0.5: ppl  157.621  agree 0.437    58.81 ms/tok  skipped 0.500 |
| ms_per_token | 61.8 | ms/token | logs/output.log | keep=0.35: ppl  715.774  agree 0.256    61.82 ms/tok  skipped 0.645 |
| ms_per_token | 58.6 | ms/token | logs/output.log | keep=0.25: ppl 2269.004  agree 0.121    58.62 ms/tok  skipped 0.750 |
| ms_per_token | 58.1 | ms/token | logs/output.log | tau=0.1: ppl   19.764  agree 0.990    58.10 ms/tok  skipped 0.030 |
| ms_per_token | 60.3 | ms/token | logs/output.log | tau=0.3: ppl   21.332  agree 0.884    60.27 ms/tok  skipped 0.076 |
| ms_per_token | 57.9 | ms/token | logs/output.log | ekeep=0.75: ppl   19.817  agree 0.970    57.86 ms/tok  skipped 0.250 |
| ms_per_token | 56.6 | ms/token | logs/output.log | ekeep=0.6: ppl   20.032  agree 0.920    56.63 ms/tok  skipped 0.400 |
| ms_per_token | 58.1 | ms/token | logs/output.log | ekeep=0.5: ppl   19.689  agree 0.879    58.09 ms/tok  skipped 0.500 |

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
| `run/RUN.md` | 2268 | `ad74d65428b53344` |
| `run/command.txt` | 143 | `46e0dc92c0ba6758` |
| `run/environment.md` | 196 | `56c03134aa51f0b4` |
| `run/logs/output.log` | 4335 | `1c64b710050de546` |
| `run/results/summary.txt` | 249 | `717cfdeeb322da53` |

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf; nexus-ollama compile <gguf> --policy q8_0 -o qwen05-q8.nexus; NEXUS_NNS_MODEL=qwen05-q8.nexus cargo test --release -p nexus-runtime --test nns_gate real_model -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_224743Z_runtime_9ca3e3d`
