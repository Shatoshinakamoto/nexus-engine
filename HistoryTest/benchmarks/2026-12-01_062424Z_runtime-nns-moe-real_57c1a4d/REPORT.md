# 2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d - NNS-2: sffn / sdown gate inside MoE experts on Granite 4.0 H Tiny (Q8_0)

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T06:24:24Z
- **Machine:** cloud container
- **Commit / branch:** 57c1a4de / not recorded
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d](../../runs/2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 10.79 ppl, 302 ms/token; sffn=0.75 10.68, 293 ms; sffn=0.6 11.49, 277 ms; sffn=0.5 11.30, 291 ms; sdown=0.5 11.02, 305 ms. Sparse copies held about 5.1 to 5.3 GiB (under the 6 GiB cap).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## What was measured and why

Quality and speed of the Neuro-Synaptic gate once it reaches the routed experts and the shared expert of a real MoE model.

## Setup

Model: ibm-granite/granite-4.0-h-tiny-GGUF granite-4.0-h-tiny-Q4_K_M.gguf (Apache-2.0, fetched with scripts/real/fetch_models.py), compiled with nexus-ollama compile --policy q8_0 (7.4 GB .nexus, not archived). Perplexity over the 199-token held-out passage in tests/nns_moe.rs, token by token; each gated setting runs once untimed first so the sparse expert copies are built outside the timing. 4 vCPU cloud, nothing else running. Commit 57c1a4de.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v1045 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
bash -c echo 'archived from a completed run; see logs/ and results/'
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 302 | ms/token | RUN.md | off 10.79 ppl, 302 ms/token; sffn=0.75 10.68, 293 ms; sffn=0.6 11.49, 277 ms; sffn=0.5 11.30, 291 ms; sdown=0.5 11.02, 305 ms. Sparse copies held about 5.1 to 5.3 GiB (under the 6 GiB cap). |
| ms_per_token | 302.4 | ms/token | logs/moe1.log | off: ppl 10.794  302.4 ms/token  copies 0 MiB |
| ms_per_token | 293 | ms/token | logs/moe1.log | sffn=0.75: ppl 10.685  293.0 ms/token  copies 5084 MiB |
| ms_per_token | 276.8 | ms/token | logs/moe1.log | sffn=0.6: ppl 11.485  276.8 ms/token  copies 5173 MiB |
| ms_per_token | 291.2 | ms/token | logs/moe1.log | sffn=0.5: ppl 11.296  291.2 ms/token  copies 5261 MiB |
| ms_per_token | 305.4 | ms/token | logs/moe1.log | sdown=0.5: ppl 11.024  305.4 ms/token  copies 5267 MiB |
| ms_per_token | 302.4 |  | results/moe1.json | rows[0].ms_per_token |
| ms_per_token | 293.0 |  | results/moe1.json | rows[1].ms_per_token |
| ms_per_token | 276.8 |  | results/moe1.json | rows[2].ms_per_token |
| ms_per_token | 291.2 |  | results/moe1.json | rows[3].ms_per_token |
| ms_per_token | 305.4 |  | results/moe1.json | rows[4].ms_per_token |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Quality holds better than on dense models (+2 to +6 % at keep 0.5 to 0.6), but speed barely changes (0 to 8 %, within noise for one pass) while the copies cost about 5 GiB of RAM. The experts are small and this hybrid model spends much of its time outside the FFNs, so the gate is not worth turning on here.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2493 | `28a8cb738ae8146e` |
| `run/command.txt` | 132 | `44f561ea3e553e42` |
| `run/environment.md` | 210 | `580b397ddafd80b9` |
| `run/logs/moe1.log` | 1238 | `33d607d159790ac3` |
| `run/logs/output.log` | 54 | `1150521aa7239a0b` |
| `run/results/moe1.json` | 513 | `90c29a27b5de035f` |
| `run/results/summary.txt` | 271 | `f40945d0cf3e76ed` |

## How to reproduce

NEXUS_NNS_MOE_MODEL=<granite4-tiny-q8.nexus> cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d`
