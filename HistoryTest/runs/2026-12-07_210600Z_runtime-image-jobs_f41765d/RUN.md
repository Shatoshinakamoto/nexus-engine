# 2026-12-07_210600Z_runtime-image-jobs_f41765d — UNX-API-08 / UNX-RUN-08: real SD 2.1 image jobs, image preview and the fixed-seed DDIM picture

- **Date (UTC) / duration:** 2026-12-07T21:06:00Z / 1110.0 s
- **Requested by / task or thread:** thread Finish universal .nxm and NXLLM plan
- **Commit / branch / PR:** f41765da / not recorded
- **Area / components under test:** runtime-image-jobs (integration test)
- **Machine:** cloud container

## What was tested and why

An image job and an image preview now render through the native image backend. Checked over HTTP with the real SD 2.1-base model and the real safety classifiers: the job completes with progress 3/3 and names a stored, marked PNG; edit jobs without a starting picture and a hostile prompt are refused; a text preview still refuses honestly; the 512 px DDIM picture with guidance 7.5 and seed 42 has identical pixels on two renders (it is the NEXUS side of the UNX-QA-05 comparison).

## How it was run

Release nexus-runtime built (CARGO_PROFILE_DEV_DEBUG=0, CARGO_INCREMENTAL=0) from the working tree that became commit f41765da (the only later change in that commit is a #[cfg(test)] unit test). Models: sd21-base (sd2-community/stable-diffusion-2-1-base@4e63672c03), vit-nsfw-image, distilbert-nsfw-text from scripts/real/fetch_models.py. Command: python3 -I tests/real/production/live_image_jobs.py <bin> <out>.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0; duration 1110.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `f41765da` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/job_apple_256.png`: other evidence
- `artifacts/qa05_nexus_request.json`: other evidence
- `artifacts/qa05_nexus_seed42.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/live_image_jobs.out`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210600Z_runtime-image-jobs_f41765d`
