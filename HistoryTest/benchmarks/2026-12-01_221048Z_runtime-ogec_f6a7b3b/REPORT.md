# 2026-12-01_221048Z_runtime-ogec_f6a7b3b - OGEC-1b: banded native VAE decode vs candle full decode vs plain tiles (512 and 768 px, 3 photos)

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T22:10:48Z
- **Machine:** cloud container
- **Commit / branch:** f6a7b3ba8843da8f7e693b2ed70b149ec84bda97 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_221048Z_runtime-ogec_f6a7b3b](../../runs/2026-12-01_221048Z_runtime-ogec_f6a7b3b/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1837.6 s.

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
python3 -I tests/real/runtime/ogec_decode_measure.py --bench target/release/examples/ogec_decode_bench --vae /home/user/ogecmodels/sd-vae-ft-mse --taesd /home/user/ogecmodels/taesd/taesd_decoder.safetensors --images /home/user/ogecdata/src/bee.jpg /home/user/ogecdata/src/astronaut.jpg /home/user/ogecdata/src/000000039769.jpg --sides 512 768 --tiles 32:8 --shared 32:8:d32 --skip-tiny --out /home/user/ogecdata/ogec1b_final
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
| `run/NOTES.md` | 659 | `fb75b044c900e4f6` |
| `run/RUN.md` | 1426 | `2ec5a90523c0dc16` |
| `run/command.txt` | 488 | `5746f14d0052753a` |
| `run/environment.md` | 202 | `b04949d095ac8a82` |
| `run/logs/output.log` | 7160 | `a5729a7888d259a9` |
| `run/results/summary.txt` | 295 | `57a8850d258f61ba` |

## How to reproduce

Check out commit `f6a7b3ba8843` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_221048Z_runtime-ogec_f6a7b3b`
