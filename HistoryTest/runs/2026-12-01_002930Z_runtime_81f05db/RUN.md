# 2026-12-01_002930Z_runtime_81f05db — NNS-1c real model: per-layer calibrated gate on Phi-4-mini 3.8B

- **Date (UTC) / duration:** 2026-12-01T00:29:30Z / 757.8 s
- **Requested by / task or thread:** NNS-1c Neuro-Synaptic gate
- **Commit / branch / PR:** 81f05db12255dc44e917faf4e78c2c9747330bc6 / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Same calibrated-profile measurement on a larger model, compared with the single-level sdown/sffn results of run 2026-11-30_234358Z.

## How it was run

As the Qwen run; model sha256 (GGUF, .nexus): 88c00229914083cd112853aab84ed51b87bdf6b9ce42f532d8c85c7c63b1730a c0428c7e45e46b04b4474e6a30d7e668a6a2768f3b325a2104cc3df0076537c3 .

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 757.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_NNS_EPS=0.05,0.1 NEXUS_NNS_MODEL=phi4mini-q8.nexus cargo test --release -p nexus-runtime --test nns_gate real_model_calibrated -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_002930Z_runtime_81f05db`
