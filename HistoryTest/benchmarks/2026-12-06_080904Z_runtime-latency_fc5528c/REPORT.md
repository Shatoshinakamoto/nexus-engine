# 2026-12-06_080904Z_runtime-latency_fc5528c - LAT-12: latency fast paths on the Windows PC (base 6318e3e1 vs fc5528c6, spin vs rayon)

- **Category:** token-speed
- **Date (UTC):** 2026-12-06T08:09:04Z
- **Machine:** user PC (Windows)
- **Commit / branch:** fc5528c664bb46bd666636cdc36e07423ca83169 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-06_080904Z_runtime-latency_fc5528c](../../runs/2026-12-06_080904Z_runtime-latency_fc5528c/RUN.md)
- **Entry made:** 2026-12-06T09:25:02Z by `scripts/bench_archive.py add`

## Summary in plain words

Spin pool new vs base: SmolLM2 decode 1.53x, long-context decode 2.16x, 1578-token prefill 3.7x; Qwen 0.5B decode 1.35x, long 1.73x, 1579-token prefill 2.3x. Pool dispatch 1.5-2.3 us vs 9.5-42.5 us. Same token ids everywhere. Unit tests 916+52 passed, 0 failed.

passed 968, failed 0, skipped 5.

## What was measured and why

Confirms the LAT spin worker pool, parallel exact attention, top-k select and BPE rank cache on Windows (park/wake behaviour differs from Linux), and that tokens stay identical.

## Setup

Two detached worktrees on A: (base 6318e3e1, new fc5528c6), cargo build --release --example latency_lab, models SmolLM2 135M Q8_0 and Qwen2.5 0.5B Q8_0 from A:, latency_lab <model> 3 per build, NEXUS_MATVEC_POOL=rayon for the third column, LAT_ONLY=pool, then cargo test --release -p nexus-runtime -p nexus-ternary-kernels --lib on new.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.
- Environment variable set (name only, value never recorded): `Windows 11 Pro, AMD Ryzen 9 5900X 12C/24T, 95.9 GB RAM, rustc 1.99.1`

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| Pool dispatch, 200us gap, base/new | 1.86 | us (base 42.5) | metrics file | PC |
| Qwen2.5 0.5B prefill 1579 tok base/new | 6995 | ms (base 15986) | metrics file | PC |
| Qwen2.5 0.5B decode_short base/new | 52.1 | tok/s (base 38.6) | metrics file | PC |
| SmolLM2 prefill 1578 tok base/new | 3740 | ms (base 13952) | metrics file | PC |
| SmolLM2 135M decode_short base/new | 158.7 | tok/s (base 103.6) | metrics file | PC Ryzen 9 5900X, Windows 11 |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** Not measured (no power meter in the run).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

### Analysis given when the entry was made

Round-1 latency fast paths on the owner's 12-core Windows PC: spin pool 1.35x-2.16x decode, 2.3x-3.7x long prefill vs main, identical tokens; rayon pool in between. Windows spin/park confirmed.

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2240 | `45ae2c4aad36eae1` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 269 | `41874fd8d132f887` |
| `run/results/pc-results.md` | 2889 | `b8b114ec45b08566` |
| `run/results/summary.txt` | 258 | `f94e786b53a81662` |

## How to reproduce

Check out commit `fc5528c664bb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-06_080904Z_runtime-latency_fc5528c`
