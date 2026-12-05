# 2026-11-29_142851Z_grow_b2856d6 - PC phase 2: 603B Coder-32B x22 MoE grown into .nxm; probe could not load it

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-29T14:28:51Z
- **Machine:** user PC (Windows)
- **Commit / branch:** b2856d6 / claude/project-thread-jh4n8n
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-11-29_142851Z_grow_b2856d6](../../runs/2026-11-29_142851Z_grow_b2856d6/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

Grow: exit 0 in 2h11m33s; 603,531,973,632 parameters (base 32,763,876,352), 64 layers, 22 experts, k2, function_preserving true; 835 tensors (771 passthrough, 64 re-encoded = routers, reencoded_detail empty); output 365,458,060,544 bytes, sha256 a71a40c163f689e8ca29bd99a6cd15167ffe16018af0ffee099b4a1003c6de37; nxm_generation 1, family.nxm 12,288 bytes. A: free 1,108.6 GB before, 478.7 GB after (another session wrote about 264 GB meanwhile). Probe: parent Coder-32B 8/8, load 32.8 s, 1.72 tok/s. 603B MoE: llama-server did not become ready (twice). Server log: CPU_REPACK buffer of 282,454,917,120 bytes could not be allocated (PC has 95.9 GB RAM + 64 GB pagefile). Peak working set before exit 143 MB. Not tried: --no-repack (mmap weights).

passed 2, failed 1, skipped not counted.

## What was measured and why

Grow a real ~600B model on the owner's PC: 22 copies of Qwen2.5-Coder-32B-Instruct Q4_K_M as MoE experts (sparse up-cycling, k2), added to a .nxm v2.1 composite, then the 8-question llama-server answer probe against the 32B parent.

## Setup

nexus-runtime grow (release, built on the PC from b2856d6) --plan big.json --out A:\nexus-tests\grow\big\coder32-x22-moe.gguf --into A:\nexus-tests\grow\big\family.nxm --store A:\nexus-tests\grow\store --root grow=A:\nexus-tests\grow --component-id coder32-x22. Probe: tests/real/production/live_grow_probe.py --extra '--device none -ngl 0' --threads 8 --timeout 3600; one retry with server stderr logged. Logs stay on the PC (A:\nexus-tests\grow\big).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- Details were not recorded for this run.

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_s | 1.72 | tok/s | RUN.md | ...GB after (another session wrote about 264 GB meanwhile). Probe: parent Coder-32B 8/8, load 32.8 s, 1.72 tok/s. 603B MoE: llama-server did not become ready (twice). Server log: CPU_REPACK buffer of  |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Not analysed in this record; see the logs.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2904 | `67a5f66477459274` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 125 | `5c57e6ca21217cf1` |
| `run/results/summary.txt` | 394 | `fadecc445dc8fb94` |

## How to reproduce

Check out commit `b2856d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-29_142851Z_grow_b2856d6`
