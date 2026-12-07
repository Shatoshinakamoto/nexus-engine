# 2026-12-07_205445Z_runtime-latency_d4791e0 — LAT-12 two concurrent chat requests on nexus-runtime serve: same greedy answers, no stall

- **Date (UTC) / duration:** 2026-12-07T20:54:45Z / not recorded
- **Requested by / task or thread:** latency audit LAT-12
- **Commit / branch / PR:** d4791e0d / not recorded
- **Area / components under test:** runtime-latency (integration test)
- **Machine:** cloud container

## What was tested and why

Open part of LAT-12: with the spin pool default, a second request while one runs must not hang and must give the same answer (busy pool runs inline).

## How it was run

nexus-runtime serve (release, this commit) with Qwen2.5-0.5B Q8_0 GGUF in a temp models dir; two different prompts (temperature 0, max_tokens 96) each alone, then both at once, 3 rounds (two.py).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 3 rounds: both answers identical to the solo answers; pair finished in 5.02/5.35/5.20 s wall vs 3.63 + 1.44 s solo; no errors or panics in the server log.

passed 6, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d4791e0d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/two.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/server.log`: log of the run
- `logs/two.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_205445Z_runtime-latency_d4791e0`
