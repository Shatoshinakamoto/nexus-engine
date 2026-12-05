# 2026-12-01_065134Z_runtime-nns-moe-real_3f9161d - NNS-3: expert mass on Granite 4.0 H Tiny (Q8_0), with the NNS-2 gate rows repeated

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T06:51:34Z
- **Machine:** cloud container
- **Commit / branch:** 3f9161d9 / not recorded
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-12-01_065134Z_runtime-nns-moe-real_3f9161d](../../runs/2026-12-01_065134Z_runtime-nns-moe-real_3f9161d/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 10.79 ppl, 307 ms/token, experts run 9.4 % (top-6). mass 0.95: 10.78, 327 ms, 9.3 %; 0.9: 11.23, 333 ms, 8.5 %; 0.8: 11.42, 291 ms, 7.0 %; 0.7: 12.06, 275 ms, 5.7 %. Gate rows repeat run 2026-12-01_062424Z (same perplexities; times within 2 to 8 %).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## What was measured and why

How many routed experts the expert-mass setting skips on a real MoE model and what that costs in perplexity and gains in speed.

## Setup

Same model and 199-token passage as the NNS-2 run (granite-4.0-h-tiny Q4_K_M GGUF compiled --policy q8_0). Gate rows first (each warmed once), then expert mass 0.95, 0.9, 0.8, 0.7 with the gate off; experts run = evaluated / (evaluated + skipped) over 64 experts per MoE layer (top-6 routing = 9.4 %). One pass per row, 4 vCPU cloud. Commit 3f9161d9.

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
| ms_per_token | 307 | ms/token | RUN.md | off 10.79 ppl, 307 ms/token, experts run 9.4 % (top-6). mass 0.95: 10.78, 327 ms, 9.3 %; 0.9: 11.23, 333 ms, 8.5 %; 0.8: 11.42, 291 ms, 7.0 %; 0.7: 12.06, 275 ms, 5.7 %. Gate rows repeat run 2026-12-0 |
| ms_per_token | 307.1 | ms/token | logs/moe2.log | off: ppl 10.794  307.1 ms/token  copies 0 MiB |
| ms_per_token | 302.7 | ms/token | logs/moe2.log | sffn=0.75: ppl 10.685  302.7 ms/token  copies 5084 MiB |
| ms_per_token | 300.2 | ms/token | logs/moe2.log | sffn=0.6: ppl 11.485  300.2 ms/token  copies 5173 MiB |
| ms_per_token | 297.5 | ms/token | logs/moe2.log | sffn=0.5: ppl 11.296  297.5 ms/token  copies 5261 MiB |
| ms_per_token | 307 | ms/token | logs/moe2.log | sdown=0.5: ppl 11.024  307.0 ms/token  copies 5267 MiB |
| ms_per_token | 326.7 | ms/token | logs/moe2.log | mass=0.95: ppl 10.783  326.7 ms/token  experts run 9.3 % |
| ms_per_token | 333.4 | ms/token | logs/moe2.log | mass=0.9: ppl 11.235  333.4 ms/token  experts run 8.5 % |
| ms_per_token | 290.6 | ms/token | logs/moe2.log | mass=0.8: ppl 11.417  290.6 ms/token  experts run 7.0 % |
| ms_per_token | 275.4 | ms/token | logs/moe2.log | mass=0.7: ppl 12.062  275.4 ms/token  experts run 5.7 % |
| ms_per_token | 307.1 |  | results/moe2.json | rows[0].ms_per_token |
| ms_per_token | 302.7 |  | results/moe2.json | rows[1].ms_per_token |
| ms_per_token | 300.2 |  | results/moe2.json | rows[2].ms_per_token |
| ms_per_token | 297.5 |  | results/moe2.json | rows[3].ms_per_token |
| ms_per_token | 307.0 |  | results/moe2.json | rows[4].ms_per_token |
| ms_per_token | 326.7 |  | results/moe2.json | rows[5].ms_per_token |
| ms_per_token | 333.4 |  | results/moe2.json | rows[6].ms_per_token |
| ms_per_token | 290.6 |  | results/moe2.json | rows[7].ms_per_token |
| ms_per_token | 275.4 |  | results/moe2.json | rows[8].ms_per_token |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Skipping a quarter of the experts (mass 0.8) costs +5.8 % perplexity for about 5 % speed; 0.7 skips 39 % for +11.7 % and about 10 %. Times vary by 5 to 10 % between single passes (0.95 and 0.9 measured slower than off), so only the 0.7 speed-up is clearly real. Expert FFNs are a small share of this hybrid model's time.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2487 | `50aab40312dcabd2` |
| `run/command.txt` | 132 | `44f561ea3e553e42` |
| `run/environment.md` | 210 | `6a30286e46279604` |
| `run/logs/moe2.log` | 1920 | `cba937095e14566b` |
| `run/logs/output.log` | 54 | `1150521aa7239a0b` |
| `run/results/moe2.json` | 1044 | `3d431188011da14b` |
| `run/results/summary.txt` | 271 | `b1cdfa2853307bb3` |

## How to reproduce

NEXUS_NNS_MOE_MODEL=<granite4-tiny-q8.nexus> cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_065134Z_runtime-nns-moe-real_3f9161d`
