# 2026-12-13_072841Z_nti124-real-collection_5910365 — NTI-124 LocalAI collection vs the real Hugging Face Hub

- **Date (UTC) / duration:** 2026-12-13T07:28:41Z / 17.9 s
- **Requested by / task or thread:** thread Add LM Studio-style model management (NTI-124)
- **Commit / branch / PR:** 59103654332b356d215719c7b8c29b2e71f0207f / not recorded
- **Area / components under test:** nti124-real-collection (integration test)
- **Machine:** cloud container

## What was tested and why

40 entries spread over the shipped collection: files at the pinned commit have the same SHA-256 and size on the Hub; the smallest entry downloads through the production manager with SHA-256 checked; a wrong digest is refused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 17.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `59103654332b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_072841Z_nti124-real-collection_5910365`
