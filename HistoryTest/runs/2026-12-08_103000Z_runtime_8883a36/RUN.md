# 2026-12-08_103000Z_runtime_8883a36 — Single PC pass batch 2: swarm, P2P, latency and full runtime release tests on Windows

- **Date (UTC) / duration:** 2026-12-08T10:30:00Z / not recorded
- **Requested by / task or thread:** single PC pass 2026-12
- **Commit / branch / PR:** 8883a36293d00556e877597638d8ade49f95d8cf / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

PC checks from PEER-SWARM 8a.1, pc-pass-desktop-p2p-release 1-3, LATENCY 6 (LC-29, regression), NEURO-SYNAPTIC 7.20.5, FM-PC-IV-1

## How it was run

run-cpu2.ps1 on A:

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Batch 2 on main 8883a362 (Windows 11, MSVC, Ryzen 9 5900X). PASS: P2P check 1 windows_link_tests 1/1; P2P check 3 p2p_control_routes 1/1; swarm 8a.1 nexus-swarm 113/113 and runtime --lib swarm 12/12; FM-PC-IV-1 cap150 10 of 10 runs pass (not flaky); LC-29 ternary_kernel_lab 300 reps: bit_equal on all 3 shapes, speedup 1.20 / 1.19 / 1.19.
FAIL: P2P check 2 nexus-p2p-core does not compile from a clean checkout: tests/data/test-ca.pem is matched by .gitignore '*.pem' (line 38), so the file is not in the repository. Latency regression nexus-runtime --release --lib 1113 pass / 3 fail / 5 ignored: energy::tests x2 (os error 267, ':' path), p2p_control compiled_options_list (recorded copy differs on Windows). NNS 7.20.5 full nexus-runtime --release: 2747 pass / 27 fail / 10 ignored; failures beyond the batch 1 list: diag_public_lab and network_training_lab (Socket error), fit_route_http off-by-default assertion, memory_arbiter_engine_loads x2 (arbiter refuses loads: reserved bytes not released on Windows), runtime_integration conformance_route and live_axum_http_sse_ndjson assertions, fourth_mode_mesh_profiles profile_q5_telemetry_stream, fourth_mode_ix_x_real x4 (NEXUS_REAL_MODELS not set: model fetch is a download, not done on the PC).

passed 3997, failed 30, skipped 15.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `8883a36293d0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/summary-b2.tsv`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_103000Z_runtime_8883a36`
