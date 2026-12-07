# 2026-12-07_065145Z_runtime-latency_6688bd9 — LAT-9 MoE grouped expert dispatch A/B on DeepSeek-V2-Lite Q4_0 (rejected)

- **Date (UTC) / duration:** 2026-12-07T06:51:45Z / not recorded
- **Requested by / task or thread:** Find latency improvements (LAT-9 MoE)
- **Commit / branch / PR:** 6688bd948 / not recorded
- **Area / components under test:** runtime-latency (bench test)
- **Machine:** cloud container

## What was tested and why

Tried running the routed experts' gate/up and down projections of a DeepSeek MoE layer as one grouped pool dispatch each instead of one dispatch per expert (NEXUS_MOE_GROUP=1/0 switch, same build). Ship only if faster (owner rule).

## How it was run

Build = main 6688bd94 plus an uncommitted engine.rs patch (matvec_tensor_group_xs + moe_experts_grouped), discarded after this run. 3 interleaved rounds: NEXUS_MOE_GROUP=1 then 0, LAT_ONLY=decode latency_lab DeepSeek-V2-Lite-Chat-Q4_0.gguf 2. 4 vCPU cloud box, cold page cache in round 1.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

decode_short tok/s grouped 3.63 / 3.52 / 3.67 (mean 3.61), per-expert 3.66 / 3.57 / 3.43 (mean 3.55). Difference ~1.5 %, inside the box's ~30 % run-to-run noise. Same token ids every run (ids_fnv1a db40180118b88db3).

passed 6, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No measurable gain: the routed experts are already sharded across the pool per matvec, so batching dispatches saves only microseconds against ~270 ms per token. Change not shipped.

## How to reproduce

Re-apply the patch described in docs/roadmap/LATENCY-PLAN.md LAT-9 and run the loop above.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/moe_group_ab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065145Z_runtime-latency_6688bd9`
