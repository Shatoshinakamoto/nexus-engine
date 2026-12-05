# 2026-12-05_150644Z_runtime-nns-elastic-real_43c06de — Granite 4 Tiny: faster Q2A kernel and opt-in sidecar cold start; nexus-runtime crate tests

- **Date (UTC) / duration:** 2026-12-05T15:06:44Z / 1500.0 s
- **Requested by / task or thread:** NNS-9 part 3
- **Commit / branch / PR:** 43c06de3 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-elastic-real (eval test)
- **Machine:** cloud container

## What was tested and why

Whether the new Q2A lookup-table kernel and the sidecar cold start keep quality and speed on a real MoE model, and whether the crate still passes.

## How it was run

Granite 4.0 H Tiny Q8_0 .nexus with its .q2a sidecar; test real_moe_model_elastic_row (199 tokens) with NEXUS_NNS_ELASTIC=budget=2 and budget=4, cold start on (w*) and off (d*). Then cargo test --release -p nexus-runtime.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Cold start off: 2 GiB ppl 11.868, 249 ms/token; 4 GiB ppl 11.286, 225 ms/token (earlier kernel 348/319; off 10.794, 256). Cold start on: 2 GiB 12.405, 251 ms; 4 GiB 12.189, 256 ms. Crate: 949 passed, 1 failed, 5 ignored.

passed 949, failed 1, skipped 5; duration 1500.0 s.

## Failures and analysis

desktop_tasks_server::desktop_tasks_cover_slices_gpu_updates_and_media expects 422 for a hard-linked model path and gets 200; it fails the same way with this change stashed, so it is not caused by it.

## Verdict: partial

No reason recorded.

## How to reproduce

Build the sidecar with nexus-runtime elastic sidecar, then NEXUS_NNS_ELASTIC=budget=2 NEXUS_NNS_ELASTIC_SIDECAR=<model>.q2a NEXUS_NNS_ELASTIC_MODEL=<model> cargo test --release -p nexus-runtime --test nns_moe real_moe_model_elastic_row -- --nocapture (add NEXUS_NNS_ELASTIC_COLD_START=1 for cold start).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/crate-tests.log`: log of the run
- `logs/d2side.log`: log of the run
- `logs/d4side.log`: log of the run
- `logs/w2side.log`: log of the run
- `logs/w4side.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/d2side.out`: result file
- `results/d4side.out`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/w2side.out`: result file
- `results/w4side.out`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_150644Z_runtime-nns-elastic-real_43c06de`
