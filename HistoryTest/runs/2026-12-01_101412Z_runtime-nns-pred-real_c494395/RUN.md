# 2026-12-01_101412Z_runtime-nns-pred-real_c494395 — NNS-5 gate-guided neurons (pred) on Qwen2.5 0.5B

- **Date (UTC) / duration:** 2026-12-01T10:14:12Z / not recorded
- **Requested by / task or thread:** NNS-5 predictor
- **Commit / branch / PR:** c4943953e159379e8aa30e096e41e7856bf3eb67 (plus uncommitted changes) / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-pred-real (eval test)
- **Machine:** cloud container

## What was tested and why

Gate-guided neuron skipping (exact gate_proj ranks neurons; only the top rows of up_proj and columns of down_proj run) against sffn.

## How it was run

Uncommitted working tree on c4943953. NEXUS_NNS_MODEL=qwen05-q8.nexus NEXUS_NNS_SETTINGS=off,sffn=0.75,sffn=0.5,pred=0.75,pred=0.5,pred=0.35,pred=0.25 cargo test --release -p nexus-runtime --test nns_gate real_model_gate_quality_and_speed -- --nocapture; 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 19.650 / 81.9 ms; sffn 0.75 20.105 / 68.0; sffn 0.5 29.497 / 67.5; pred 0.75 20.237 / 71.2; pred 0.5 39.960 / 68.4; pred 0.35 139.6; pred 0.25 679.6. No better than sffn on this model.

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c4943953e159` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pred2-qwen05.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101412Z_runtime-nns-pred-real_c494395`
