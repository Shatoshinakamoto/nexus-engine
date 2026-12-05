# 2026-11-30_234358Z_runtime_4693c38 - NNS-1b real model: input-major sparse FFN on Phi-4-mini 3.8B (Q4_K_M GGUF compiled to Q8_0)

- **Category:** quality-speed
- **Date (UTC):** 2026-11-30T23:43:58Z
- **Machine:** cloud container
- **Commit / branch:** 4693c38b3dd7bbcdd1517fa4c7efa0fea608ce70 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_234358Z_runtime_4693c38](../../runs/2026-11-30_234358Z_runtime_4693c38/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 433.8 s.

## What was measured and why

Does the NNS-1b sparse FFN give a whole-token speed-up on a larger model where the FFN is a bigger share of the work, and at what quality cost? Native NEXUS run.

## Setup

unsloth/Phi-4-mini-instruct-GGUF Q4_K_M (pinned in models.lock.json) compiled with nexus-ollama compile --policy q8_0. GGUF and .nexus sha256: 88c00229914083cd112853aab84ed51b87bdf6b9ce42f532d8c85c7c63b1730a c0428c7e45e46b04b4474e6a30d7e668a6a2768f3b325a2104cc3df0076537c3 . Settings off, ekeep=0.5, sdown=0.5, sdown=0.4, sffn=0.75, sffn=0.6 over the fixed passage, plus the projection microbench. Nothing else running. 4 vCPU cloud container.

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
cargo test --release -p nexus-runtime --test nns_gate real_model -- --nocapture --test-threads=1
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 333.5 | ms/token | logs/output.log | test real_model_gate_quality_and_speed ...        off: ppl   13.792  agree 1.000   333.51 ms/tok  skipped 0.000 |
| ms_per_token | 333.1 | ms/token | logs/output.log | ekeep=0.5: ppl   14.555  agree 0.889   333.07 ms/tok  skipped 0.500 |
| ms_per_token | 306.5 | ms/token | logs/output.log | sdown=0.5: ppl   14.749  agree 0.889   306.52 ms/tok  skipped 0.500 |
| ms_per_token | 308.4 | ms/token | logs/output.log | sdown=0.4: ppl   15.733  agree 0.794   308.44 ms/tok  skipped 0.600 |
| ms_per_token | 301.6 | ms/token | logs/output.log | sffn=0.75: ppl   14.798  agree 0.910   301.56 ms/tok  skipped 0.250 |
| ms_per_token | 282.8 | ms/token | logs/output.log | sffn=0.6: ppl   15.891  agree 0.774   282.79 ms/tok  skipped 0.400 |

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
| `run/RUN.md` | 2067 | `c91ab45c8f753c8e` |
| `run/command.txt` | 160 | `1711f6364a57a15e` |
| `run/environment.md` | 196 | `9f1af023ac1dbd26` |
| `run/logs/output.log` | 4044 | `23926984957d0e43` |
| `run/results/summary.txt` | 249 | `17af3e4dd73df8fd` |

## How to reproduce

NEXUS_NNS_SETTINGS=off,ekeep=0.5,sdown=0.5,sdown=0.4,sffn=0.75,sffn=0.6 NEXUS_NNS_MODEL=phi4mini-q8.nexus cargo test --release -p nexus-runtime --test nns_gate real_model -- --nocapture --test-threads=1

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_234358Z_runtime_4693c38`
