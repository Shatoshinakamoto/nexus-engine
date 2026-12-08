# 2026-12-08_083853Z_runtime-fitroute_9af8d86 — GET /v1/nexus/fit: live HTTP test + fit_facts unit tests (+ real-model smoke in results)

- **Date (UTC) / duration:** 2026-12-08T08:38:53Z / 291.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9af8d86cc71e9be15436034cfc91a63c2226cd81 / not recorded
- **Area / components under test:** runtime-fitroute (integration test)
- **Machine:** cloud container

## What was tested and why

read-only fit route for the IDE context ring (HX-13): off by default, listed models only, header facts and fits/tight/wont-fit verdict, refusals

## How it was run

cargo test --release -p nexus-runtime --test fit_route_http; real smoke: NEXUS_FIT_ROUTE=1 nexus-runtime serve over hard-linked Qwen2.5 0.5B and Qwen3.5 0.8B Q8_0 GGUFs, curl ?model=..&ctx=8192 (output in results)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 291.3 s.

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
- `results/fit_route_real.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_083853Z_runtime-fitroute_9af8d86`
