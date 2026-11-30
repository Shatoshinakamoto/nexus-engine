# 2026-11-30_104224Z_local-models-pc_cea255c — Owner's PC: new gpt-oss:20b pull and the families fixed in PR 333

- **Date (UTC) / duration:** 2026-11-30T10:42:24Z / not recorded
- **Requested by / task or thread:** Replace mock features with real ones
- **Commit / branch / PR:** cea255c0 / not recorded
- **Area / components under test:** local-models-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

After PR 333: the fresh Ollama gpt-oss:20b (llama.cpp layout), vision-language models converted as text, Granite Code biases, the new refusals (embedding, Qwen3.5, legacy gptoss), and the gemma-3-4b .nxm digest failure from the previous run.

## How it was run

ollama pull gpt-oss:20b (owner's request); live_local_models.py with --convert/--name for 11 models, q8_0 nxm-v2 convert job then one chat each in nexus-runtime; nexus-ollama compile of gemma-3-4b twice to compare hashes. Raw lines on the PC at A:\nexus-tests\run5-stdout.txt; results/pc-report.md is the summary sent back.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

30 checks, 7 failed. Pass: gpt-oss:20b new pull (Paris), qwen3-vl (coherent thinking, cut at 32 tokens), granite-code (Paris), LM Studio gemma-3-4b (Paris). Expected refusals: laya (modern-bert), embeddinggemma and qwen3-embedding (chat refused: embedding model), qwen3.5-rana (Gated DeltaNet), gpt-oss:latest old blob (re-pull). gemma-3-4b compiled twice: byte-identical (SHA-256 DAA30824...), both answer Paris.

passed 23, failed 7, skipped not counted.

## Failures and analysis

gemma3:12b chat: matvec shape mismatch for token_embd (W rows 262144, vocab 262145). ministral-3:14b chat: payload digest mismatch after a completed convert job (intermittent; previous run hit gemma-3-4b). gpt-oss:20b answer correct but generation does not stop at end of turn.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `cea255c0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc-report.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_104224Z_local-models-pc_cea255c`
