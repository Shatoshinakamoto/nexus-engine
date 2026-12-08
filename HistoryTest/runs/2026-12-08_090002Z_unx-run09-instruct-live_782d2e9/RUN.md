# 2026-12-08_090002Z_unx-run09-instruct-live_782d2e9 — RUN-09 instruction editing live, first run (4/5)

- **Date (UTC) / duration:** 2026-12-08T09:00:02Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 782d2e9a7946b69278e776dee358db165a990468 / not recorded
- **Area / components under test:** unx-run09-instruct-live (e2e test)
- **Machine:** cloud container

## What was tested and why

Native InstructPix2Pix edits through POST /v1/nexus/image/generate (task instruction-editing): own-output edit, consent for outside pictures, refusals, diffusers reference from the same noise, CLIP direction.

## How it was run

tests/real/production/live_instruct_edit.py on a release build of the uncommitted working tree that the next commit records (image_instruct_edit.rs + image_produce wiring).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4/5. Edit matches diffusers: max 1/255, SSIM 1.0; CLIP moved from red (0.288 vs 0.238) to blue (0.260 vs 0.306), directional 0.398. Consent 403 then 200. IE-010 failed on the test's own expectation: the bad-width refusal says 'width-not-multiple...', the test looked for 'size'.

passed 4, failed 1, skipped 0.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Test expectation bug only (refusal text), fixed and rerun.

## How to reproduce

python3 -I tests/real/production/live_instruct_edit.py --bin target/release/nexus-runtime --models-dir <sd21-base + instruct-pix2pix + safety> --work <dir> --ref-python <venv python> --clip-dir <clip-vit-b32>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ie_run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/ie_summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_090002Z_unx-run09-instruct-live_782d2e9`
