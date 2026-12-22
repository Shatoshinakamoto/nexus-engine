# 2026-12-22_143447Z_share_0ad5296 — Community hub fit check on a real runtime: split models, picture encoders, adapters (CSH-44, CSH-59)

- **Date (UTC) / duration:** 2026-12-22T14:34:47Z / 7.0 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** 0ad5296b8ceb1a6e09df7bbfc16523979b36e96c / main
- **Area / components under test:** share (e2e test)
- **Machine:** cloud container

## What was tested and why

A real nexus-runtime process must grade a listed adapter against the models in its models folder: a split model is one model under its first file (also when a part is missing, which is said), a picture encoder is named as one and never offered as a fit, and the earlier grades and refusals are unchanged. The header of a real Qwen2.5-0.5B-Instruct GGUF file is part of the check.

## How it was run

One script (artifacts/fit-gate.sh) builds both programs from this commit and runs scripts/real/csh_fit_check.sh with them on 127.0.0.1:18437 in a private temporary folder. No model is run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 64, failed 0, skipped 0 (packages); exit code 0; duration 7.0 s.

## Failures and analysis

None.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash fit-gate.sh GGUF_HEAD WIDTH from the repository root (the script is in artifacts/). GGUF_HEAD was the first 16 MiB of qwen2.5-0.5b-instruct-q4_k_m.gguf from Hugging Face, WIDTH 896.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/fit-gate.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143447Z_share_0ad5296`
