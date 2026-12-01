# 2026-12-01_101411Z_runtime-nns-pred-real_c494395 — NNS-5 low-rank neuron predictor on Qwen2.5 0.5B (negative)

- **Date (UTC) / duration:** 2026-12-01T10:14:11Z / not recorded
- **Requested by / task or thread:** NNS-5 predictor
- **Commit / branch / PR:** c4943953e159379e8aa30e096e41e7856bf3eb67 (plus uncommitted changes) / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-pred-real (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a training-free rank-64 copy of gate_proj and up_proj can pick which FFN neurons to compute (Deja Vu-style contextual sparsity) as well as sffn.

## How it was run

Uncommitted working tree on c4943953. The rows labelled pred= in this log are the LOW-RANK predictor, which was renamed lpred= before commit; pred= now means the gate-guided mode. NEXUS_NNS_MODEL=qwen05-q8.nexus NEXUS_NNS_SETTINGS=off,sffn=0.75,sffn=0.5,pred=0.9,pred=0.75,pred=0.5,pred=0.35 cargo test --release -p nexus-runtime --test nns_gate real_model_gate_quality_and_speed -- --nocapture; built-in 199-token passage; 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off 19.650 ppl 82.7 ms/token; sffn 0.75 20.105 / 77.6; sffn 0.5 29.497 / 72.6; low-rank 0.9 30.631 / 109.0; 0.75 79.717 / 97.3; 0.5 667.8 / 89.9; 0.35 2713 / 84.2. The low-rank predictor ranks neurons badly and its cost makes it slower than dense.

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
- `logs/pred-qwen05.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101411Z_runtime-nns-pred-real_c494395`
