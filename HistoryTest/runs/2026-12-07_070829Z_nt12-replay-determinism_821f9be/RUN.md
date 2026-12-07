# 2026-12-07_070829Z_nt12-replay-determinism_821f9be — NT-12 research: native LoRA training is bit-reproducible (runs, thread counts, resident vs swept)

- **Date (UTC) / duration:** 2026-12-07T07:08:29Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 821f9be239d3076182e0903012a6dc1da444b6df / main
- **Area / components under test:** nt12-replay-determinism (eval test)
- **Machine:** cloud container

## What was tested and why

train-lora repeated with RAYON_NUM_THREADS 1/2/4, resident and swept, BF16 and F32 export, two models; seed change as control

## How it was run

nexus-runtime train-lora ... then update inspect; compare body_sha256

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All same-seed runs give identical body_sha256 per model/export dtype; seed 7 differs (control)

passed 11, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Roadmap NT-12 verifiable training: can a verifier replay a peer's training and get the same bytes?

## How to reproduce

Check out commit `821f9be239d3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/det-report.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070829Z_nt12-replay-determinism_821f9be`
