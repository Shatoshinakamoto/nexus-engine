# 2026-12-07_212114Z_runtime-sweep_772f8d4 — Sweep roadmap 2026-12-07: sweep_exec/sweep_plus/sweep_sources unit tests + sweep route test

- **Date (UTC) / duration:** 2026-12-07T21:21:14Z / 8.5 s
- **Requested by / task or thread:** Thread: Finish sweep modes roadmap
- **Commit / branch / PR:** 772f8d40077545c3fd322681fdfb4d309218b6cf (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-sweep (unit test)
- **Machine:** cloud container

## What was tested and why

New opt-in sweep extras (sweep_plus.rs: governor policies, rule router, HyDE, dense RRF, two-level, votes, confidence floor, map-merge), sweep sources (sweep_sources.rs: documents, dataset rows, confined folders), streaming route, model-defaults route and composite defaults (SWP-14..18, C3, C6, C8, R2..R4, R7, R8). Route test drives a synthetic tiny model over HTTP.

## How it was run

cargo test -p nexus-runtime --lib --test sweep_routes_http sweep (debug, no debuginfo). The synthetic GGUF fixture's context_length is raised to 4096 in the test so the sweep system prompt fits its byte-level tokenizer; answers are noise, so the route test checks shapes, limits and refusals only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 0 (tests); exit code 0; duration 8.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_TEST_DEBUG=0 cargo test -p nexus-runtime --lib --test sweep_routes_http sweep

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212114Z_runtime-sweep_772f8d4`
