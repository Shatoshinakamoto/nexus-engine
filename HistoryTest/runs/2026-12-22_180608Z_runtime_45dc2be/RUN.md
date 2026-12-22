# 2026-12-22_180608Z_runtime_45dc2be — The real GGUF adapter equals its merged model: SmolLM2 135M, 32 and 16 bit file, on both forms of the base (CSH-60)

- **Date (UTC) / duration:** 2026-12-22T18:06:08Z / 10.5 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 45dc2be56301bb512fa76e70b63453c99fa37cfb / main
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

The four pairs of run 2026-12-22_180221Z_runtime_45dc2be that did not start there, because the script gave the test the folder of the GGUF adapter instead of the file. The adapter (30 layers of SmolLM2 135M, published as a 32 bit and a 16 bit GGUF file) is bound to the base model as a safetensors folder and as a 16 bit GGUF file and compared with the model whose weights had the adapter added by another program.

## How it was run

real-adapters.sh FOLDER merged-bt (artifact, corrected): one start of the ignored test real_adapter_equals_its_merged_model per pair, optimised test program, CPU only, no network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Every pair names the largest difference of a next-word score to the merged model, with and without the adapter.

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 10.5 s.

## Failures and analysis

The log's last line counts the failed pairs.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash real-adapters.sh FOLDER merged-bt

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/merge_gguf.py`: other evidence
- `artifacts/real-adapters.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_180608Z_runtime_45dc2be`
