# 2026-12-08_090645Z_unx-run09-instruct-live_a444fed — RUN-09 instruction editing live (5/5)

- **Date (UTC) / duration:** 2026-12-08T09:06:45Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** a444fed08867ae1fce3eb3d88970719d0e55c589 / not recorded
- **Area / components under test:** unx-run09-instruct-live (e2e test)
- **Machine:** cloud container

## What was tested and why

Native InstructPix2Pix edits through POST /v1/nexus/image/generate (task instruction-editing): own-output edit marked and stored, consent for outside pictures, named refusals, equality with the diffusers reference from the same noise, CLIP edit direction.

## How it was run

tests/real/production/live_instruct_edit.py, release build of a444fed08867ae1fce3eb3d88970719d0e55c589 (sd21-base makes the source picture; instruct-pix2pix fp16 read as f32; 4 vCPU).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

5/5. 'make the car blue' at 256 px, 20 DDIM steps, guidance 7.5 / picture 1.5: max 1/255 and SSIM 1.0 vs diffusers StableDiffusionInstructPix2PixPipeline from the same noise; CLIP red/blue caption scores 0.288/0.238 before -> 0.260/0.306 after, directional 0.398, picture similarity 0.928. Outside picture 403 without consent, 200 with (consent linked). Missing picture, picture guidance 9.0, NaN, width 250 refused.

passed 5, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All checks passed.

## How to reproduce

python3 -I tests/real/production/live_instruct_edit.py --bin target/release/nexus-runtime --models-dir <sd21-base + instruct-pix2pix + safety> --work <dir> --ref-python <venv python> --clip-dir <clip-vit-b32>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ie_run2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/ie_summary2.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_090645Z_unx-run09-instruct-live_a444fed`
