# 2026-11-28_163144Z_w1-batched-forward_7b864ac - Batched multi-sequence weight pass: identical output and speed-up on real models

- **Category:** token-speed
- **Date (UTC):** 2026-11-28T16:31:44Z
- **Machine:** cloud container
- **Commit / branch:** 7b864acf1fc2b1aff43480f0c1706b2d6737caab / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_163144Z_w1-batched-forward_7b864ac](../../runs/2026-11-28_163144Z_w1-batched-forward_7b864ac/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 155.4 s.

## What was measured and why

Real SmolLM2-135M and Qwen2.5-0.5B (Q8_0) served with the one-token-at-a-time path (NEXUS_BATCHED_FORWARD=0) and the batched weight pass: output must be identical for long-prompt prefill, 8 concurrent batched requests and prompt-lookup speculation; timings recorded

## Setup

python3 -I tests/real/runtime/test_batched_forward_real.py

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
python3 -I tests/real/runtime/test_batched_forward_real.py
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
| `run/RUN.md` | 1820 | `53ca069164a151b5` |
| `run/command.txt` | 122 | `c6086535dd607ac4` |
| `run/environment.md` | 207 | `21bf6419fd377a90` |
| `run/logs/output.log` | 460 | `e39125b6f39cbc2d` |
| `run/results/summary.txt` | 260 | `e391314ef432c1f7` |

## How to reproduce

python3 scripts/real/fetch_models.py fetch smollm2-135m-instruct qwen2.5-0.5b-instruct; cargo build --release -p nexus-runtime -p nexus-ollama; python3 -I tests/real/runtime/test_batched_forward_real.py

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_163144Z_w1-batched-forward_7b864ac`
