# 2026-12-13_045458Z_dialects-nti100_f1ca5b5 — NTI-100 gate: Claude Code, Codex, Qwen Code chat cells direct to nexus-runtime

- **Date (UTC) / duration:** 2026-12-13T04:54:58Z / not recorded
- **Requested by / task or thread:** NTI-100
- **Commit / branch / PR:** f1ca5b5019e557936fce54d3f9390f1ea082cdb4 / not recorded
- **Area / components under test:** dialects-nti100 (e2e test)
- **Machine:** cloud container

## What was tested and why

Gate of plan row NTI-100: real coding-agent clients talk straight to nexus-runtime's /v1/messages (Claude Code), /v1/responses (Codex) and /v1/chat/completions (Qwen Code) with no proxy or router.

## How it was run

nexus-runtime serve (release, commit under test) on 127.0.0.1:11500, model qwen2.5-coder-1.5b-instruct-q4_k_m.gguf, dialects anthropic-messages + responses enabled, NEXUS_RUNTIME_CLAMP_MAX_TOKENS=1. Clients: Claude Code 2.1.337, Codex 0.177.3 (wire_api responses, model_instructions_file with one short line), Qwen Code (npm). Prompt 'Reply with the single word: ready', short system prompt, dummy local key, telemetry off, stdin closed. Script artifacts/run_cells.sh.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3/3 cells pass: Claude Code exit 0 'ready' (12 s warm; 69-104 s cold earlier), Codex exit 0 'ready' (1 s warm, 41 s cold), tokens used 1,985 after the usage fix (0 before), Qwen Code exit 0 'ready' (178 s). Full-size prompts (Claude Code ~14k tokens) did not finish within 40 min on this 4-core box (prefill ~17-20 tok/s, abandoned requests keep computing): logged as PC check NTI-PC-2 and runtime row.

passed 3, failed 0, skipped not counted.

## Failures and analysis

Earlier Codex timeouts were Codex waiting on stdin ('Reading additional input from stdin'), not the runtime.

## Verdict: pass

No reason recorded.

## How to reproduce

Start the runtime as in How, enable both dialects via POST /v1/nexus/dialects, run artifacts/run_cells.sh (needs the three clients installed and a Codex config as described).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/config.toml`: other evidence
- `artifacts/run_cells.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/claude-code.err`: log of the run
- `logs/claude-code.out`: log of the run
- `logs/claude-full-prompt-timeout.log`: log of the run
- `logs/codex.err`: log of the run
- `logs/codex.out`: log of the run
- `logs/qwen-code.err`: log of the run
- `logs/qwen-code.out`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/cells.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_045458Z_dialects-nti100_f1ca5b5`
