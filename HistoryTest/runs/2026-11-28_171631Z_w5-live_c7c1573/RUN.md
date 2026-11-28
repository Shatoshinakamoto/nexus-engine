# 2026-11-28_171631Z_w5-live_c7c1573 — Image-to-image live run

- **Date (UTC) / duration:** 2026-11-28T17:16:31Z / 236.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c7c1573685853f73d1f5373725a6c223f92d0494 / not recorded
- **Area / components under test:** w5-live (e2e test)
- **Machine:** cloud container

## What was tested and why

Real SD-Turbo image-to-image with the ViT image classifier: own-output start, outside picture with consent, hostile pictures, plus the earlier image checks

## How it was run

live_media_image.py against the release runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 236.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c7c157368585` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_171631Z_w5-live_c7c1573`
