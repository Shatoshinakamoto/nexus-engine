# 2026-12-12_174140Z_lmstudio-api_9992786 — NTI-14 gate: LM Studio's documented REST examples against nexus-runtime with Qwen2.5-1.5B-Instruct Q4_K_M

- **Date (UTC) / duration:** 2026-12-12T17:41:40Z / 61.9 s
- **Requested by / task or thread:** NTI-14 native tools plan
- **Commit / branch / PR:** 9992786f6c9650cc58d3f14b5dfa107ba0b8743e (plus uncommitted changes) / not recorded
- **Area / components under test:** lmstudio-api (e2e test)
- **Machine:** cloud container

## What was tested and why

Sends the requests from LM Studio's public REST docs (quickstart, stateful chats, streaming events, list, load, unload, download; read 2026-12-12) to the release runtime with NEXUS_LMSTUDIO_API=1 and a management token, and checks LM Studio's documented shapes. Only the model name differs from the docs. The two MCP/plugin examples must be refused (CWE-918).

## How it was run

Release nexus-runtime at commit 9992786 serving /tmp models dir with qwen2.5-1.5b-instruct-q4_k_m.gguf (Qwen/Qwen2.5-1.5B-Instruct-GGUF, 1,117,320,736 bytes) on 127.0.0.1, CPU only (4 cores shared with the NTI-3 study). Token passed by env var name; never printed.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 61.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_LMSTUDIO_API=1 NEXUS_MANAGEMENT_TOKEN=... nexus-runtime serve --models-dir DIR --port 11513; python3 -I scripts/research/nti14_rest_examples.py --base http://127.0.0.1:11513 --model qwen2.5-1.5b-instruct-q4_k_m --token-env NEXUS_MANAGEMENT_TOKEN

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_174140Z_lmstudio-api_9992786`
