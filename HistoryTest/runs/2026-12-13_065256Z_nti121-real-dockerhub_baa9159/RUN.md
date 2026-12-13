# 2026-12-13_065256Z_nti121-real-dockerhub_baa9159 — NTI-121 real Docker Hub gate: search and tags pass, registry manifest refused (HTTP 429 anonymous pull limit)

- **Date (UTC) / duration:** 2026-12-13T06:52:56Z / 6.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** baa91599 / not recorded
- **Area / components under test:** nti121-real-dockerhub (integration test)
- **Machine:** cloud container

## What was tested and why

Real ai/ namespace search finds ai/smollm2; tag list gives 135m-q4_K_M; manifest + 105 MB GGUF download then digest check. Blocked at the manifest: Docker's anonymous pull limit (100/hour per address) was used up on the shared cloud address before this run.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 101; duration 6.9 s.

## Failures and analysis

Manifest GET answered 429 TOOMANYREQUESTS (x-ratelimit-remaining 0;w=3600). Not a NEXUS fault; download and digest check not reached.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `baa91599` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_065256Z_nti121-real-dockerhub_baa9159`
