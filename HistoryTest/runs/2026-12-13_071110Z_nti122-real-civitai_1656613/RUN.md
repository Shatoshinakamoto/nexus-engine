# 2026-12-13_071110Z_nti122-real-civitai_1656613 — NTI-122 real Civitai gate: safe-content lock on real searches, LoRA download with SHA-256

- **Date (UTC) / duration:** 2026-12-13T07:11:10Z / 9.6 s
- **Requested by / task or thread:** thread Add LM Studio-style model management (NTI-122)
- **Commit / branch / PR:** 16566138d8ae301c87cf0e3d11720c2375866526 / not recorded
- **Area / components under test:** nti122-real-civitai (integration test)
- **Machine:** cloud container

## What was tested and why

Real Civitai searches screened by the locked safe-content check (mature-word searches must keep no unsafe row); version 89026 (4.7 MB SD 1.5 LoRA) downloaded via civitai.com redirect, SHA-256 equal to Civitai's, safetensors header parses; wrong digest refused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 9.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `16566138d8ae` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_071110Z_nti122-real-civitai_1656613`
