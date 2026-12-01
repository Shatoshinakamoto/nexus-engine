# 2026-12-01_022748Z_runtime-ogec_37b67ad — OGEC-2 per-patch convergence and patch freezing on real SD-Turbo, 512 px, 4 steps

- **Date (UTC) / duration:** 2026-12-01T02:27:48Z / 1075.6 s
- **Requested by / task or thread:** OGEC-2
- **Commit / branch / PR:** 37b67ad977d8276e73129111fa86e06a1e7b78a9 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (eval test)
- **Machine:** cloud container

## What was tested and why

Spec 3.1 lateral-inhibition patch freezing: per-step relative change of SD-Turbo's noise prediction per 2x2-latent patch (16 px, DiT-sized), share of patches under thresholds, and the picture change when patches below tau reuse their last prediction (what a token-skipping model would compute).

## How it was run

SD-Turbo (stabilityai/sd-turbo, pinned, licence opt-in accepted by the owner 2026-12-01), native candle CPU, 512x512, 4 steps, seeds 1000..1003, 4 fixed benign prompts, tau 0 (profile) then 0.05/0.1/0.2; PSNR against the tau=0 picture of the same seed. 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1075.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release -p nexus-runtime --example ogec_patch_profile; target/release/examples/ogec_patch_profile <sd-turbo> <out> 4 2 512 0.05,0.1,0.2 -- <prompts>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/stdout.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_022748Z_runtime-ogec_37b67ad`
