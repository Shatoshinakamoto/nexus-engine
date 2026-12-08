# 2026-12-08_092000Z_unx-run09-lora-reference_5599e20 — RUN-09 LoRA reference, kohya file in diffusers (harness errors)

- **Date (UTC) / duration:** 2026-12-08T09:20:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 5599e20de41b715d7e34299f79d551815b90aaf9 / not recorded
- **Area / components under test:** unx-run09-lora-reference (eval test)
- **Machine:** cloud container

## What was tested and why

First tries of the LoRA reference comparison, feeding the kohya fixture to diffusers.

## How it was run

Same setup as run 092835Z but diffusers loaded the kohya file directly.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

No comparison made. Try 1: diffusers offline mode needs weight_name (fixed in sd_reference_compare.py). Try 2: diffusers 0.35.2 raised 'Could not automatically infer state dict type' for the text-encoder half of the kohya file (log of try 2 not kept: overwritten by the next run; the log here is try 1).

passed 0, failed 0, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: invalid

Reference harness could not load the adapter; not a NEXUS result. Replaced by run 2026-12-08_092835Z using the PEFT file with identical values.

## How to reproduce

see run 2026-12-08_092835Z

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log_kohya_attempt.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_092000Z_unx-run09-lora-reference_5599e20`
