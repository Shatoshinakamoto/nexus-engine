# 2026-12-01_101412Z_runtime-nns-pred-real_c494395-2 — NNS-5 gate-guided neurons (pred) on Phi-4-mini

- **Date (UTC) / duration:** 2026-12-01T10:14:12Z / not recorded
- **Requested by / task or thread:** NNS-5 predictor
- **Commit / branch / PR:** c4943953e159379e8aa30e096e41e7856bf3eb67 (plus uncommitted changes) / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-pred-real (eval test)
- **Machine:** cloud container

## What was tested and why

Gate-guided neuron skipping against sffn on a 3.8B dense model.

## How it was run

Uncommitted working tree on c4943953. NEXUS_NNS_MODEL=phi4mini-q8.nexus NEXUS_NNS_SETTINGS=off,sffn=0.75,sffn=0.6,pred=0.75,pred=0.6,pred=0.5 cargo test --release -p nexus-runtime --test nns_gate real_model_gate_quality_and_speed -- --nocapture; 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 13.792 / 518.8 ms; sffn 0.75 14.798 (+7.3 %) / 464.3 (-10.5 %); sffn 0.6 15.891 / 410.2; pred 0.75 14.373 (+4.2 %) / 474.9 (-8.5 %); pred 0.6 16.068 / 444.9; pred 0.5 18.011 / 446.4.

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
- `logs/pred-phi4-summary.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101412Z_runtime-nns-pred-real_c494395-2`
