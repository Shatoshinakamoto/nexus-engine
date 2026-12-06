# 2026-12-06_070559Z_router9_311e1e0-6 — Hermes Agent 0.19.0 through 9router vs nexus-router9 (local llama3.2 / qwen3)

- **Date (UTC) / duration:** 2026-12-06T07:05:59Z / not recorded
- **Requested by / task or thread:** port-9router-routing
- **Commit / branch / PR:** 311e1e0a3b76d2e1bb763c9e80ae38788a4a1dd5 / not recorded
- **Area / components under test:** router9 (e2e test)
- **Machine:** cloud container

## What was tested and why

Does Hermes work with local Ollama models behind each router? Task: create hello.txt containing hi.

## How it was run

hermes_run.sh: Hermes custom provider pointing at each router's /v1, combo 'hermes'. Tap logs prompt_eval_count. NEXUS max_num_ctx 65536 (Hermes needs 64K).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

llama3.2:3b: 9router prompt cut to 2050 of 13,360 tokens, tool call written as text, no file (28 s): FAIL. NEXUS all 13,360 tokens (num_ctx 24576), hello.txt = hi (351 s CPU): PASS. llama3.2:1b: 9router 2050 tokens, prose: FAIL; NEXUS 13,360 tokens but the 1B model wrote the call as text / malformed JSON even with rescue: FAIL (model quality). qwen3:1.7b via 9router passed despite truncation.

passed 2, failed 3, skipped not counted.

## Failures and analysis

nexus-hermes (exit 1 in 1 s) was a setup error: Hermes ignored env keys and returned 401 before the config file was written; not a router result. 1B failures are model quality: rescue only converts well-formed calls.

## Verdict: partial

NEXUS fixes the truncation and passes with a 3B model; 1B models are too weak for Hermes's tool format.

## How to reproduce

tools/hermes_run.sh <name> <base_url> hermes for each router.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hermes/9router-hermes-3b/hermes.err`: other evidence
- `artifacts/hermes/9router-hermes-3b/hermes.out`: other evidence
- `artifacts/hermes/9router-hermes-3b/summary.txt`: other evidence
- `artifacts/hermes/9router-hermes-3b/tap.jsonl`: other evidence
- `artifacts/hermes/9router-hermes-llama/hermes.err`: other evidence
- `artifacts/hermes/9router-hermes-llama/hermes.out`: other evidence
- `artifacts/hermes/9router-hermes-llama/summary.txt`: other evidence
- `artifacts/hermes/9router-hermes-llama/tap.jsonl`: other evidence
- `artifacts/hermes/9router-hermes/hermes.err`: other evidence
- `artifacts/hermes/9router-hermes/hermes.out`: other evidence
- `artifacts/hermes/9router-hermes/summary.txt`: other evidence
- `artifacts/hermes/9router-hermes/tap.jsonl`: other evidence
- `artifacts/hermes/9router-hermes/work/hello.txt`: other evidence
- `artifacts/hermes/nexus-hermes-3b/hermes.err`: other evidence
- `artifacts/hermes/nexus-hermes-3b/hermes.out`: other evidence
- `artifacts/hermes/nexus-hermes-3b/summary.txt`: other evidence
- `artifacts/hermes/nexus-hermes-3b/tap.jsonl`: other evidence
- `artifacts/hermes/nexus-hermes-3b/work/hello.txt`: other evidence
- `artifacts/hermes/nexus-hermes-llama-rescue/hermes.err`: other evidence
- `artifacts/hermes/nexus-hermes-llama-rescue/hermes.out`: other evidence
- `artifacts/hermes/nexus-hermes-llama-rescue/summary.txt`: other evidence
- `artifacts/hermes/nexus-hermes-llama-rescue/tap.jsonl`: other evidence
- `artifacts/hermes/nexus-hermes-llama/hermes.err`: other evidence
- `artifacts/hermes/nexus-hermes-llama/hermes.out`: other evidence
- `artifacts/hermes/nexus-hermes-llama/summary.txt`: other evidence
- `artifacts/hermes/nexus-hermes-llama/tap.jsonl`: other evidence
- `artifacts/hermes/nexus-hermes/hermes.err`: other evidence
- `artifacts/hermes/nexus-hermes/hermes.out`: other evidence
- `artifacts/hermes/nexus-hermes/summary.txt`: other evidence
- `artifacts/hermes/nexus-hermes/tap.jsonl`: other evidence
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

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_070559Z_router9_311e1e0-6`
