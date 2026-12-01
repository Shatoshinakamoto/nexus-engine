# 2026-12-01_002651Z_runtime_81f05db — NNS-1c real model: per-layer calibrated gate on Qwen2.5 0.5B

- **Date (UTC) / duration:** 2026-12-01T00:26:51Z / 158.4 s
- **Requested by / task or thread:** NNS-1c Neuro-Synaptic gate
- **Commit / branch / PR:** 81f05db12255dc44e917faf4e78c2c9747330bc6 / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

Does a per-layer keep fraction, calibrated so each projection output changes by at most eps, beat one keep fraction for every layer? Native run.

## How it was run

Calibrate on a fixed 170-token text (CALIBRATION in tests/nns_gate.rs), 90th percentile per layer, output-error criterion on gate_proj (FFN input) and down_proj (intermediate); measure on the fixed 199-token PASSAGE. Model sha256 (GGUF, .nexus): ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e 85ff72bc960420c7119a57da276f6eaffbf111e3a48fb5d7788952e9dbd7c757 .

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 158.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_NNS_EPS=0.1,0.2,0.3 NEXUS_NNS_MODEL=qwen05-q8.nexus cargo test --release -p nexus-runtime --test nns_gate real_model_calibrated -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_002651Z_runtime_81f05db`
