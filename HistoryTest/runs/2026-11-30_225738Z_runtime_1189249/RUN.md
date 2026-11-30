# 2026-11-30_225738Z_runtime_1189249 — Direct model loading, real models: Qwen 2.5 0.5B Q4_K_M and Q8_0 (Ollama store), SmolLM2 135M BF16 safetensors, plain GG

- **Date (UTC) / duration:** 2026-11-30T22:57:38Z / 40.6 s
- **Requested by / task or thread:** Load other model formats natively thread
- **Commit / branch / PR:** 1189249919077939616febd4a18964429e675e71 / claude/project-thread-zg5fjf
- **Area / components under test:** runtime (e2e test)
- **Machine:** cloud container

## What was tested and why

NFL-1 real run (native, in-process, no Ollama or llama.cpp process, no .nxm conversion). Three fixed questions per model (capital of France, 12 x 12, largest planet), greedy. Qwen 2.5 0.5B from the Ollama registry: the default tag (Q4_K_M, transcoded to Q8_0 in RAM) and the Q8_0 tag (every tensor zero-copy), both through an Ollama store layout with their own template; SmolLM2-135M-Instruct BF16 safetensors from Hugging Face (transcoded); the Q8_0 GGUF as a plain file, compared with the same file converted to .nexus (q8_0); then the HTTP server: /api/tags lists direct models, /api/chat answers by name, traversal name and unknown settings key refused, turning the setting off removes them.

## How it was run

release build; models fetched from registry.ollama.ai (sha256 checked against the manifest) and huggingface.co; scripts in artifacts/ (real_run.sh, server_run.sh), run with NFL_MODELS pointing at the model folder

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 40.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `118924991907` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/real_run.sh`: other evidence
- `artifacts/server_run.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_225738Z_runtime_1189249`
