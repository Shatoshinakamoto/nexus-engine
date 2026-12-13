# 2026-12-13_034541Z_client-matrix-nti99_9a2f6a5 — NTI-99 chat cells: Gemini CLI 0.73.0 through router9 to the native runtime (real Qwen2.5-Coder 1.5B)

- **Date (UTC) / duration:** 2026-12-13T03:45:41Z / 488.6 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 9a2f6a504d0286ad9db027ca361a4dcbcce7a775 / not recorded
- **Area / components under test:** client-matrix-nti99 (e2e test)
- **Machine:** cloud container

## What was tested and why

The last cell of NTI-99: the real Gemini CLI (0.73.0, telemetry off, throw-away HOME, dummy key) talks to nexus-router9's Gemini surface (/v1beta/models/*:streamGenerateContent?alt=sse), which turns the request into OpenAI chat and sends it to nexus-runtime serving the real Qwen2.5-Coder 1.5B Q8_0 on loopback. Chat cell: 'Reply with the single word: ready'; pass = the CLI printed an answer and exited 0. Two cells: the Gemini model alias gemini-2.5-flash mapped by router9 to the local model, and the local model named directly.

## How it was run

router9 (target/debug, built at 277c4ab0) on 127.0.0.1:20201 with provider rt = http://127.0.0.1:11532/v1 (max_output_tokens 4096) and alias gemini-2.5-flash -> rt/qwen2.5-coder-1.5b-instruct-q8_0; nexus-runtime release (c8b35af5 tree) on 11532 with the 1.5B and the 7B GGUFs; scripts/research/nti28_client_matrix.py --clients gemini-cli --cells chat, timeout 480 s per cell.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 488.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Start nexus-runtime serve --models-dir DIR --port 11532 and nexus-router9 --host 127.0.0.1 --port 20201 --config router9.json (in the artifact), install @google/gemini-cli 0.73.0 with npm --ignore-scripts, then run cells.sh OUTDIR (in the artifact).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/arch/logs-alias/gemini-cli-router9-runtime-alias-chat.log`: other evidence
- `artifacts/arch/logs-direct-name/gemini-cli-router9-runtime-direct-chat.log`: other evidence
- `artifacts/arch/matrix.jsonl`: other evidence
- `artifacts/arch/router9.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_034541Z_client-matrix-nti99_9a2f6a5`
