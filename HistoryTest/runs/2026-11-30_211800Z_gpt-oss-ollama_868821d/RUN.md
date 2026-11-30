# 2026-11-30_211800Z_gpt-oss-ollama_868821d — Ollama gpt-oss:20b (llama.cpp layout) converts natively and stops at end of turn; read-back verification

- **Date (UTC) / duration:** 2026-11-30T21:18:00Z / not recorded
- **Requested by / task or thread:** Replace mock features with real ones
- **Commit / branch / PR:** 868821d8e8f844ba7f5be63c313a5b3e07e4689a / not recorded
- **Area / components under test:** gpt-oss-ollama (e2e test)
- **Machine:** cloud container

## What was tested and why

Fixes for the owner's PC run 5: gpt-oss from Ollama kept writing after its answer (no chat template in the GGUF), intermittent .nxm digest failures at load, and Ollama gemma3:12b head rows < tokenizer size.

## How it was run

Ollama registry gpt-oss:20b model blob (sha256:8ecb5d4a..., digest checked), nexus-ollama compile --policy q4_0 to .nxm (now with read-back verification), nexus-runtime run --chat --max-tokens 64 --json for two prompts. cargo test --release -p nexus-ollama -p nexus-runtime. The gemma3:12b head fix is covered by a unit test only (the owner's older blob is not on the registry).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Convert 436 s, 4923 tensors, verified on read-back. 'Paris' (1 token, finish stop) and 'The product of 12 and 7 is 84.' (12 tokens, finish stop). cargo test: all suites ok (37 result lines, 0 failed).

passed 2, failed 0, skipped not counted.

## Failures and analysis

none; gemma3:12b not run on the real file here

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `868821d8e8f8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cargo-test3.txt`: log of the run
- `logs/gptoss-compile.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gptoss-chat.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_211800Z_gpt-oss-ollama_868821d`
