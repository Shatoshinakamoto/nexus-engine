# 2026-12-08_105201Z_runtime-nns-elastic-671b_8883a36 — NNS 7.20: 671B .nexus sidecar, verify, elastic off / budget 8 / cold start

- **Date (UTC) / duration:** 2026-12-08T10:52:01Z / 7294.0 s
- **Requested by / task or thread:** single PC pass 2026-12 (NNS 7.20 1-3)
- **Commit / branch / PR:** 8883a36293d00556e877597638d8ade49f95d8cf / not recorded
- **Area / components under test:** runtime-nns-elastic-671b (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

NNS 7.20 steps 1-3

## How it was run

nns\run-all.ps1 -Steps sidecar,verify,a,b,c under run-watch.ps1 (1 s samples), release build at 8883a362, model A:\nexus-tests\nt14\model\deepseek-v3-671b.nexus read-only, sidecar on A:

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

NNS 7.20 steps 1-3 on the 671B DeepSeek .nexus (payload re-hashed OK first). Step 1: Q2A sidecar 14,848 experts, 367.8 GB -> 245.2 GB in 1,517 s (2,223 s wall); elastic verify ok, 0 damaged (1,416 s). Step 2, same prompt and limits as 7.18 (18 prompt tokens, 7 generated, token by token), answer identical in all three ("The capital of France is Paris."):
- off: first token 472.6 s, wall 1,406 s, routed experts 465 s, peak working set 77.3 GB, private 1.86 GB.
- budget=8 + sidecar: first token 237.4 s, wall 1,183 s, routed experts 164 s; elastic hot_runs=1082 cold_runs=10518 sidecar_runs=10518 hot_experts=173 released 374.7 GB; peak WS 80.5 GB, private 2.32 GB.
- budget=8 + sidecar + COLD_START=1: first token 276.2 s, wall 1,065 s, routed experts 231 s; hot_runs=851 cold_runs=10749; peak WS 80.8 GB, private 2.32 GB.
Whole-disk reads (C: and A: share one NVMe): 508 / 468 / 462 GB. Step 3 (working set, 1 s samples): grows to 75-80 GB during load (first ~5 min) and stays there through prefill and decode in off and budget 8; in the cold-start run it dropped to 13 GB late in the run, so released pages do leave the working set there. Private memory stays at about 2 GB: the working set is file-backed, reclaimable pages.

passed 5, failed 0, skipped not counted; duration 7294.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `8883a36293d0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/runs.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_105201Z_runtime-nns-elastic-671b_8883a36`
