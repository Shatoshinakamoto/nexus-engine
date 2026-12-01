# 2026-12-01_100500Z_runtime-diffusion_ebd4065 — SD 2.1-base multi-step (DDIM / UniPC, guidance) native on candle

- **Date (UTC) / duration:** 2026-12-01T10:05:00Z / not recorded
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-7 multi-step diffusion)
- **Commit / branch / PR:** ebd4065ceb1aa0fccdedf650fc8e921d7f6da378 / not recorded
- **Area / components under test:** runtime-diffusion (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-7: tests/sd_multistep_real.rs on the real SD 2.1-base weights (sd21-base lock entry, openrail++): byte-identical repeat with the same seed, a different seed differs, the step hook sees every step and a replacement changes the picture, a wrong-shape replacement and out-of-range requests are refused, and four 512x512 pictures (DDIM 25 steps, UniPC 20 steps with and without guidance, a second prompt) are not flat or noise.

## How it was run

NEXUS_REAL_SD2_DIR=<sd21-base folder> NEXUS_SD2_OUT=<scratch> cargo test --release -p nexus-runtime --test sd_multistep_real -- --nocapture (uncommitted working tree on top of ebd4065; the code is committed unchanged afterwards). 4 vCPU cloud container, f32 CPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed. Load 14 s. DDIM 25 steps 592 s (23.7 s/step), UniPC 20 steps 465 s (23.2 s/step), unguided UniPC 20 steps 283 s (14.2 s/step), cat prompt 438 s. Pictures: an oil-painted lighthouse on rocks at sunset (both schedulers), a grey cat on a green sofa; reviewed by eye. PNGs in artifacts/.

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All checks passed and the pictures follow their prompts.

## How to reproduce

Check out commit `ebd4065ceb1a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/sd2_out/ddim25.png`: other evidence
- `artifacts/sd2_out/unipc20-cat.png`: other evidence
- `artifacts/sd2_out/unipc20-g1.png`: other evidence
- `artifacts/sd2_out/unipc20.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sd_run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_100500Z_runtime-diffusion_ebd4065`
