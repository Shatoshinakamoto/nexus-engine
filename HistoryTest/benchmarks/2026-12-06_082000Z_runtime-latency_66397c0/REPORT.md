# 2026-12-06_082000Z_runtime-latency_66397c0 - LAT round 2: parallel thresholds, shards per thread, grouped projections (cloud A/B)

- **Category:** token-speed
- **Date (UTC):** 2026-12-06T08:20:00Z
- **Machine:** cloud container
- **Commit / branch:** 66397c06eceed981f793406b574fab2975902d99 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-06_082000Z_runtime-latency_66397c0](../../runs/2026-12-06_082000Z_runtime-latency_66397c0/RUN.md)
- **Entry made:** 2026-12-06T09:25:02Z by `scripts/bench_archive.py add`

## Summary in plain words

Matvec threshold 32 Ki: SmolLM2 decode 44.0 -> 75.2 tok/s (4 interleaved rounds; 48.6 -> 82.2 in the 5-round sweep), Qwen 17.5 both. 512-token prefill unchanged. Attention 1<<14 vs 1<<18: SmolLM2 long decode 49.5 vs 43, 1578-token prefill 8.3 vs 9.2 s; Qwen 1579-token prefill 17.4 vs 19.5 s (2 runs, noisy). Grouped projections: 87.8 vs 87.9 (SmolLM2), 18.0 vs 17.9 (Qwen): no gain. One token hash per model in every run (identical tokens).

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Which round-2 candidates are faster: matvec serial/parallel threshold with the spin pool (LAT-21), attention split threshold (LAT-22), grouped q/k/v and gate/up dispatch (LAT-8). Same build, env switches, interleaved runs.

## Setup

latency_lab LAT_ONLY=decode (64-token greedy after a short prompt, median of 3 per run) and the full lab for the attention sweep; SmolLM2 135M Q8_0 and Qwen2.5 0.5B Q8_0; 4 vCPU cloud box; scripts in results (sweep_min.sh, ab2.sh, ab3.sh). Runs used the working tree that became 66397c06; the only later differences are the grouped-projection default (measured here via the env switch) and comments.

Only a written report of this run is available here: the raw logs are not in this folder.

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
| SmolLM2 grouped projections off/on | 87.9 | tok/s (off; on 87.8) | metrics file | cloud, 5 interleaved |
| Qwen2.5 0.5B decode_short, threshold 32Ki | 17.5 | tok/s | metrics file | cloud |
| Qwen2.5 0.5B decode_short, threshold 512Ki | 17.5 | tok/s | metrics file | cloud |
| SmolLM2 135M decode_short, threshold 32Ki (LAT-21) | 75.2 | tok/s | metrics file | cloud 4 vCPU, median of 4 interleaved |
| SmolLM2 135M decode_short, threshold 512Ki | 44 | tok/s | metrics file | cloud 4 vCPU, median of 4 interleaved |
| tokens_per_s | 75.2 | tok/s | RUN.md | Matvec threshold 32 Ki: SmolLM2 decode 44.0 -> 75.2 tok/s (4 interleaved rounds; 48.6 -> 82.2 in the 5-round sweep), Qwen 17.5 both. 512-token prefill unchanged. Attention 1<<14 vs 1<<18: SmolLM2 long |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** Not measured (cloud VM, no power counters).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

### Analysis given when the entry was made

Lowering the parallel matvec threshold to 32 Ki elements with the spin pool sped up SmolLM2 short decode 1.7x (its attention projections were serial); Qwen 0.5B is Q8-kernel bound and unchanged. Grouped projection dispatch showed no gain on 4 vCPU.

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2696 | `c015353d285088e2` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 134 | `66c938ec6554a8c6` |
| `run/results/SUMMARY.md` | 2845 | `845cb80c5b16ab21` |
| `run/results/ab2.sh` | 895 | `6fea97f1ff0032c8` |
| `run/results/ab2.txt` | 22510 | `69fdc9b41cbc8f65` |
| `run/results/ab3.sh` | 456 | `c2c6e05e95971697` |
| `run/results/ab3.txt` | 2978 | `6c59265fde977fec` |
| `run/results/summary.txt` | 292 | `980f08fe0e0eabb1` |
| `run/results/sweep_min.sh` | 472 | `e7e251f559ae068b` |
| `run/results/sweep_min.txt` | 4533 | `8047d25343b37729` |

## How to reproduce

Check out commit `66397c06ecee` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_082000Z_runtime-latency_66397c0`
