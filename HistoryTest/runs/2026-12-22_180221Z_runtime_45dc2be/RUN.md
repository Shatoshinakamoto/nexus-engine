# 2026-12-22_180221Z_runtime_45dc2be — Real public adapters equal their merged models: 12 for Qwen2.5 0.5B, 3 for SmolLM2 135M (CSH-60)

- **Date (UTC) / duration:** 2026-12-22T18:02:21Z / 164.7 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 45dc2be56301bb512fa76e70b63453c99fa37cfb / main
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Sixteen real adapter files from fifteen public repositories (PEFT and GGUF LoRA) are converted, bound to a real base model and used for a next-word score. For ten pairs the same adapter was merged into the weights by another program (numpy, float64), and the scores have to be the same. Base models: Qwen2.5 0.5B Instruct as a safetensors folder, SmolLM2 135M Instruct as a safetensors folder and as a 16 bit GGUF file.

## How it was run

real-adapters.sh (artifact): one start of the ignored test real_adapter_equals_its_merged_model per pair, optimised test program, CPU only, no network. The merged models were made with merge.py and merge_gguf.py (artifacts).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Every line of the log names the rank, the number of layers, how far the adapter moves the scores of the plain model, and with a merged model the largest difference to it.

passed 16, failed 4, skipped 0 (tests); exit code 1; duration 164.7 s.

## Failures and analysis

The log's last line counts the failed pairs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Download the adapters named in docs/features/community-sharing-hub.md (section on adapters in use) and their base models, merge with merge.py, then: bash real-adapters.sh FOLDER

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/merge.py`: other evidence
- `artifacts/merge_gguf.py`: other evidence
- `artifacts/real-adapters.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_180221Z_runtime_45dc2be`
