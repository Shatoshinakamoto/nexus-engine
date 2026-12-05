# 2026-12-01_014503Z_runtime-ogec_70c4366 - OGEC-1 full vs tiled vs TAESD decode of SD latents, real photos, CPU

- **Category:** media-speed
- **Date (UTC):** 2026-12-01T01:45:03Z
- **Machine:** cloud container
- **Commit / branch:** 70c4366cbec36b79a34355abecd3135aa6dbd94f / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_014503Z_runtime-ogec_70c4366](../../runs/2026-12-01_014503Z_runtime-ogec_70c4366/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2155.5 s.

## What was measured and why

Spec 3.1 tiled micro-VAE decoding: time, peak memory and picture quality of the full sd-vae-ft-mse decoder, the same decoder over overlapping latent tiles, and the TAESD tiny decoder, on the same latents from 5 public photos at 512 and 768 px.

## Setup

Models: stabilityai/sd-vae-ft-mse and madebyollin/taesd (MIT, pinned in scripts/real/models.lock.json). Photos: COCO val2017 000000039769/000000000139/000000000632, HF documentation-images bee.jpg and diffusers/astronaut.jpg, centre-cropped. Each decode in its own process, OGEC_RUNS=1, 4 vCPU cloud container.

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
python3 -I tests/real/runtime/ogec_decode_measure.py --bench target/release/examples/ogec_decode_bench --vae /home/user/ogecmodels/sd-vae-ft-mse --taesd /home/user/ogecmodels/taesd/taesd_decoder.safetensors --images /home/user/ogecdata/src/000000039769.jpg /home/user/ogecdata/src/000000000139.jpg /home/user/ogecdata/src/000000000632.jpg /home/user/ogecdata/src/bee.jpg /home/user/ogecdata/src/astronaut.jpg --sides 512 768 --tiles 32:8 64:8 --out /home/user/ogecdata/run1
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
| `run/NOTES.md` | 1112 | `9b2b3313a7cc2cdb` |
| `run/RUN.md` | 2182 | `6be86e331110ee93` |
| `run/command.txt` | 537 | `bb9a56bdc9e07c9d` |
| `run/environment.md` | 202 | `4a9a5ec93ce65904` |
| `run/logs/output.log` | 11237 | `221b58cadaef95bc` |
| `run/results/results.json` | 13160 | `42098b5e028fad8b` |
| `run/results/summary.txt` | 295 | `1dce1ff8fff2bc12` |

## How to reproduce

cargo build --release -p nexus-runtime --example ogec_decode_bench; OGEC_RUNS=1 python3 tests/real/runtime/ogec_decode_measure.py --bench target/release/examples/ogec_decode_bench --vae <sd-vae-ft-mse> --taesd <taesd>/taesd_decoder.safetensors --images <photos> --sides 512 768 --tiles 32:8 64:8 --out <dir>

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_014503Z_runtime-ogec_70c4366`
