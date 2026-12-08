# 2026-12-08_084744Z_runtime-fitroute_9af8d86 — GET /v1/nexus/fit live HTTP test (the earlier run's filter skipped it)

- **Date (UTC) / duration:** 2026-12-08T08:47:44Z / 2.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9af8d86cc71e9be15436034cfc91a63c2226cd81 / not recorded
- **Area / components under test:** runtime-fitroute (integration test)
- **Machine:** cloud container

## What was tested and why

off by default (404), listed GGUF answers gguf-header facts (resident 64, KV 16 B/token) and verdict fits, no paths in the answer; missing model 404, traversal name 400, ctx 0 and ctx > 1M 400

## How it was run

cargo test --release -p nexus-runtime --test fit_route_http

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9af8d86cc71e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_084744Z_runtime-fitroute_9af8d86`
