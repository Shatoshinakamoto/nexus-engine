# 2026-12-06_070559Z_router9_311e1e0-2 — Claude Code 2.1.337 through 9router vs nexus-router9 (local qwen3:1.7b)

- **Date (UTC) / duration:** 2026-12-06T07:05:59Z / not recorded
- **Requested by / task or thread:** port-9router-routing
- **Commit / branch / PR:** 311e1e0a3b76d2e1bb763c9e80ae38788a4a1dd5 / not recorded
- **Area / components under test:** router9 (e2e test)
- **Machine:** cloud container

## What was tested and why

Does Claude Code work with a local Ollama model behind each router? Task: create hello.txt containing hi.

## How it was run

cc_run.sh: Claude Code -p with ANTHROPIC_BASE_URL at 9router (20128) or nexus-router9 (20129); a tap (tap.py) between router and Ollama logs num_ctx and prompt_eval_count. Full tool set, and a second 9router run with --tools Write (small prompt).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Full tools: 9router 249 s, prompt_eval_count 2050 of ~10,700 tokens (Ollama default 4096 window), no hello.txt: FAIL. NEXUS 169 s, num_ctx 20480, prompt_eval_count 10756, hello.txt = hi: PASS; second turn reused the loaded model (first byte 2.5 s). Write-only tools (prompt fits 4k): 9router 110 s PASS.

passed 2, failed 1, skipped not counted.

## Failures and analysis

9router fails only because the prompt is truncated by Ollama's default context; NEXUS sizes num_ctx per request.

## Verdict: pass

NEXUS passes the case 9router fails; 9router's failure reproduced with the root cause measured.

## How to reproduce

Start Ollama, 9router dev server and nexus-router9 with tools/nexus-router9-test-config.json; run tools/cc_run.sh.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cc/9router-cc-full/claude.err`: other evidence
- `artifacts/cc/9router-cc-full/claude.json`: other evidence
- `artifacts/cc/9router-cc-full/summary.txt`: other evidence
- `artifacts/cc/9router-cc-full/tap.jsonl`: other evidence
- `artifacts/cc/9router-cc/claude.err`: other evidence
- `artifacts/cc/9router-cc/claude.json`: other evidence
- `artifacts/cc/9router-cc/summary.txt`: other evidence
- `artifacts/cc/9router-cc/tap.jsonl`: other evidence
- `artifacts/cc/9router-cc/work/hello.txt`: other evidence
- `artifacts/cc/nexus-cc-full/claude.err`: other evidence
- `artifacts/cc/nexus-cc-full/claude.json`: other evidence
- `artifacts/cc/nexus-cc-full/summary.txt`: other evidence
- `artifacts/cc/nexus-cc-full/tap.jsonl`: other evidence
- `artifacts/cc/nexus-cc-full/work/hello.txt`: other evidence
- `artifacts/tools/cc_run.sh`: other evidence
- `artifacts/tools/dump_reg.mjs`: other evidence
- `artifacts/tools/hermes_run.sh`: other evidence
- `artifacts/tools/nexus-router9-test-config.json`: other evidence
- `artifacts/tools/rr_run.sh`: other evidence
- `artifacts/tools/tap.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_070559Z_router9_311e1e0-2`
