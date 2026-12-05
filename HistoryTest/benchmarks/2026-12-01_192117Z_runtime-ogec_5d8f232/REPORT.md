# 2026-12-01_192117Z_runtime-ogec_5d8f232 - OGEC-5 barge-in: 20 trials, step cancel incl. check before chunk decode (Parler Q8, live VAD, 20 ms ticks)

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T19:21:17Z
- **Machine:** cloud container
- **Commit / branch:** 5d8f2322d4b98257b9033a82d48f84358923bc2e / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_192117Z_runtime-ogec_5d8f232](../../runs/2026-12-01_192117Z_runtime-ogec_5d8f232/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 80.1 s.

## What was measured and why

Not described.

## Setup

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
target/release/examples/ogec_barge_in /home/user/ogecmodels/parler-tts-tiny step 20 42
```

## Key measurements

No numbers were found automatically; read the summary above and the raw data.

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
| `run/NOTES.md` | 424 | `3591cdc0b8fa188d` |
| `run/RUN.md` | 1431 | `e1b0ca3c21d822b1` |
| `run/command.txt` | 150 | `de9dbff15cc9727f` |
| `run/environment.md` | 202 | `2bf35600453f8452` |
| `run/logs/output.log` | 5456 | `9fce2e798438e066` |
| `run/results/summary.txt` | 293 | `94fa3a32da281686` |

## How to reproduce

Check out commit `5d8f2322d4b9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_192117Z_runtime-ogec_5d8f232`
