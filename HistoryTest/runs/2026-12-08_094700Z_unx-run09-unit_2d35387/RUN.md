# 2026-12-08_094700Z_unx-run09-unit_2d35387 — RUN-09 image unit tests (lora, produce, instruct, backend, sd)

- **Date (UTC) / duration:** 2026-12-08T09:47:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 2d35387349d4382539f87506cf460b3fca4b085d / not recorded
- **Area / components under test:** unx-run09-unit (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the image modules after LoRA adapters were wired into the image route.

## How it was run

cargo test --release -p nexus-runtime --lib -- image_lora image_produce image_instruct image_backend image_diffusion_sd

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

22 passed, 0 failed.

passed 22, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

CARGO_PROFILE_RELEASE_DEBUG=0 cargo test --release -p nexus-runtime --lib -- image_lora image_produce image_instruct image_backend image_diffusion_sd

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/unit_clean.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_094700Z_unx-run09-unit_2d35387`
