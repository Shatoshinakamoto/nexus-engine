# 2026-12-22_105147Z_bench_13c75d5 — NBS-47 runtime pick route in the built runtime, with a real model

- **Date (UTC) / duration:** 2026-12-22T10:51:47Z / 101.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 13c75d519708cf571d6b4fff020b203734b3cddc (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/nbs_runtime_pick_routes.sh: GET /v1/nexus/bench/pick in a built nexus-runtime serve. Off (409) without both settings; token needed; the smallest of three weight files that meets the minimum is named; another key's better result, the interval, hardware, bad queries and a newer bad run behave as documented. Real part: the Qwen2.5-0.5B Q4_K_M file is picked at its real signed GSM8K score (51 of 100), refused at 0.52, and answers a chat request under the picked name.

## How it was run

Debug binaries of nexus-runtime, nexus-bench and nexus-share; loopback only; CPU only; NBS_REAL_DIR points at the scratch folder with the real model and its signed records.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 101.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `13c75d519708` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_105147Z_bench_13c75d5`
