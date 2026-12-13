# 2026-12-13_064314Z_nti127-real-filters_440bf90 — NTI-127 real gate: every Discover filter narrows real Hugging Face and ModelScope results

- **Date (UTC) / duration:** 2026-12-13T06:43:14Z / 11.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 440bf905 / not recorded
- **Area / components under test:** nti127-real-filters (integration test)
- **Machine:** cloud container

## What was tested and why

Formats GPTQ/AWQ/FP8/ONNX/diffusers/LoRA and five modalities return matching rows; commercial, size range, fits-in-8-GiB and one licence each keep a strict subset whose rows match; no-login removes gated rows; ModelScope rerank + size range.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 11.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `440bf905` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_064314Z_nti127-real-filters_440bf90`
