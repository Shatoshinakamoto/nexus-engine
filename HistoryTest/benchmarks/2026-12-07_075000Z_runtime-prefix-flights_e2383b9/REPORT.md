# 2026-12-07_075000Z_runtime-prefix-flights_e2383b9 - AR-20 prefix flights A/B: 8-request cold burst, flights off vs on (Qwen2.5-0.5B)

- **Category:** prefill-latency
- **Date (UTC):** 2026-12-07T07:50:00Z
- **Machine:** cloud container
- **Provenance:** measured: the numbers come from the source run, executed on the machine named above
- **Commit / branch:** e2383b96 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-07_075000Z_runtime-prefix-flights_e2383b9](../../runs/2026-12-07_075000Z_runtime-prefix-flights_e2383b9/RUN.md)
- **Entry made:** 2026-12-07T07:58:28Z by `scripts/bench_archive.py add`

## Summary in plain words

Flights off, cold: 84.8 s and 87.6 s, 6,048 duplicate tokens. Flights on, cold: 12.7 s and 13.8 s, 0 duplicate tokens, 7 followers, 182-183 wait ticks, 7 late hits. Warm order: 12.0-14.2 s. Speed-up of a cold burst 6.3-6.7x; reaches the warm-cache time.

passed 1, failed not counted, skipped not counted.

## What was measured and why

Wall time for 8 chat requests sharing an ~880-token system prompt sent at once, with NEXUS_PREFIX_FLIGHTS=0 and default (on), against a warm-cache order

## Setup

NEXUS_PREFIX_FLIGHTS=0 then default: python3 -I scripts/real/prefix_flight_probe.py qwen2.5-0.5b-instruct 8 3000 (two cold+warm pairs each, fresh server per order, 4 vCPU, release build of e2383b96)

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
| wall_s | 84.8 |  | results/fl2/flight_off.jsonl | wall_s |
| wall_s | 12 |  | results/fl2/flight_off.jsonl | wall_s |
| wall_s | 87.6 |  | results/fl2/flight_off.jsonl | wall_s |
| wall_s | 14.2 |  | results/fl2/flight_off.jsonl | wall_s |
| wall_s | 12.7 |  | results/fl2/flight_on.jsonl | wall_s |
| wall_s | 13.9 |  | results/fl2/flight_on.jsonl | wall_s |
| wall_s | 13.8 |  | results/fl2/flight_on.jsonl | wall_s |
| wall_s | 14.2 |  | results/fl2/flight_on.jsonl | wall_s |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

### Analysis given when the entry was made

Prefix flights remove 6,048 duplicate prompt tokens in an 8-request cold burst; wall time drops 6.3-6.7x to the warm-cache time.

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 2024 | `73a202a2fe83a5eb` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 141 | `dce27854b8f583f0` |
| `run/results/fl2/flight_off.jsonl` | 2053 | `3b757dff86bdc541` |
| `run/results/fl2/flight_on.jsonl` | 2051 | `235bfe5105ee7d54` |
| `run/results/summary.txt` | 256 | `f76c1d4d8cadf58a` |

## How to reproduce

Check out commit `e2383b96` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-07_075000Z_runtime-prefix-flights_e2383b9`
