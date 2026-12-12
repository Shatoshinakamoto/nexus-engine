# 2026-12-12_130957Z_runtime-fitfacts_31341e8 — RTM-2 header facts vs engine on real SmolLM2-135M (BF16 safetensors + q8_0 .nexus)

- **Date (UTC) / duration:** 2026-12-12T13:09:57Z / 1.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 31341e858187260a88db0bdb5c4c7ef1a6993d15 / not recorded
- **Area / components under test:** runtime-fitfacts (integration test)
- **Machine:** cloud container

## What was tested and why

fit_facts_check.py: nexus-fit resident/KV vs nexus-runtime bench

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_DIRECT_LOAD=1 python3 -I tests/real/runtime/fit_facts_check.py --bin target/release <SmolLM2-135M-Instruct folder> <smol-q8.nexus>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130957Z_runtime-fitfacts_31341e8`
