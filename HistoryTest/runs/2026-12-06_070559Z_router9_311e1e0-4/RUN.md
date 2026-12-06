# 2026-12-06_070559Z_router9_311e1e0-4 — Round robin over two local models with one loaded slot: reloads per request

- **Date (UTC) / duration:** 2026-12-06T07:05:59Z / not recorded
- **Requested by / task or thread:** port-9router-routing
- **Commit / branch / PR:** 311e1e0a3b76d2e1bb763c9e80ae38788a4a1dd5 / not recorded
- **Area / components under test:** router9 (e2e test)
- **Machine:** cloud container

## What was tested and why

Does round robin thrash model loads?

## How it was run

rr_run.sh: 6 requests to a round-robin combo of qwen3:0.6b and qwen2.5:0.5b, OLLAMA_MAX_LOADED_MODELS=1; count loads in the Ollama log.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9router 6 loads in 6 requests; NEXUS 1 load (rotates only among loaded local models).

passed 1, failed 1, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Thrash reproduced for 9router, absent in NEXUS.

## How to reproduce

tools/rr_run.sh for each router.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rr/9router-rr/answers.txt`: other evidence
- `artifacts/rr/9router-rr/summary.txt`: other evidence
- `artifacts/rr/nexus-rr/answers.txt`: other evidence
- `artifacts/rr/nexus-rr/summary.txt`: other evidence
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

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_070559Z_router9_311e1e0-4`
