# 2026-11-28_133245Z_w2-roundtrip_f74ecca - W2 round trips re-run after the follow-up fixes

- **Category:** token-speed
- **Date (UTC):** 2026-11-28T13:32:45Z
- **Machine:** cloud container
- **Commit / branch:** f74ecca73fc1f9b91c8c5e3c93f4bd24ca7b134e / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_133245Z_w2-roundtrip_f74ecca](../../runs/2026-11-28_133245Z_w2-roundtrip_f74ecca/RUN.md)
- **Entry made:** 2026-12-02T06:29:40Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 26.0 s.

## What was measured and why

same driver as the first W2 round-trip run; compile-nxm output now loads, unpack returns config.json, trailing bytes refused

## Setup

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
python3 -I tests/fixtures/w2/real_run_w2.py --out /tmp/w2run-c --profile release
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ttft_ms | 9.87 |  | logs/output.log | [FAIL   ] R6-flip-weights load of tampered file: rc=0 leak=False msg='[nexus-runtime] prompt_tokens=2 generated_tokens=4 ttft_ms=9.87 tok/s=216.37 active_ratio=1.000 kv_b' |
| tok_per_s | 216.4 |  | logs/output.log | [FAIL   ] R6-flip-weights load of tampered file: rc=0 leak=False msg='[nexus-runtime] prompt_tokens=2 generated_tokens=4 ttft_ms=9.87 tok/s=216.37 active_ratio=1.000 kv_b' |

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
| `run/RUN.md` | 1442 | `852dc2ad1739472f` |
| `run/command.txt` | 144 | `a5d6ff4c15983a50` |
| `run/environment.md` | 201 | `7f64f290c73719c3` |
| `run/logs/output.log` | 5426 | `ce050889b5c526f6` |
| `run/results/summary.txt` | 293 | `6485ac2531f92783` |

## How to reproduce

python3 -I tests/fixtures/w2/real_run_w2.py --out /tmp/w2run --profile release

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_133245Z_w2-roundtrip_f74ecca`
