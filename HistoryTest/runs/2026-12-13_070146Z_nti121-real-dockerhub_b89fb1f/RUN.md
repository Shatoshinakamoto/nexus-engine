# 2026-12-13_070146Z_nti121-real-dockerhub_b89fb1f — NTI-121 real Docker Hub gate retry after pull limit reset

- **Date (UTC) / duration:** 2026-12-13T07:01:46Z / 7.2 s
- **Requested by / task or thread:** thread Add LM Studio-style model management (NTI-121)
- **Commit / branch / PR:** b89fb1f885eef13645f3d5aa02a458394525f8b7 (plus uncommitted changes) / not recorded
- **Area / components under test:** nti121-real-dockerhub (integration test)
- **Machine:** cloud container

## What was tested and why

Search ai/ namespace, read tags, fetch manifest with anonymous token, download a GGUF layer and check its SHA-256, refuse a wrong digest. Retry of the 065256Z run that hit HTTP 429.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 7.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b89fb1f885ee` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_070146Z_nti121-real-dockerhub_b89fb1f`
