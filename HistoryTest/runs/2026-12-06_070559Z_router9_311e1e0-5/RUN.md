# 2026-12-06_070559Z_router9_311e1e0-5 — nexus-router9 modes (fusion, smart, warm-first) and /r9 nest in nexus-proxy

- **Date (UTC) / duration:** 2026-12-06T07:05:59Z / not recorded
- **Requested by / task or thread:** port-9router-routing
- **Commit / branch / PR:** 311e1e0a3b76d2e1bb763c9e80ae38788a4a1dd5 / not recorded
- **Area / components under test:** router9 (integration test)
- **Machine:** cloud container

## What was tested and why

The remaining routing strategies and the opt-in nest.

## How it was run

One request per combo (local-fusion, local-smart, local-warm) against the stand-alone router; nexus-proxy started without and with NEXUS_ROUTER9=1: /r9/health, /r9/v1/models, cross-origin /r9/api/status, a chat via /r9.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Fusion answered from panel + judge; smart picked the code-tagged qwen3 for a coding prompt; warm-first used the loaded model. Proxy: off returns 404 router9_off; on serves health, models with context lengths, refuses a cross-origin management call (403), chat via llama3.2:3b returns OK.

passed 7, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All checks behaved as designed.

## How to reproduce

See tools/ and the curl lines in r9-proxy-smoke.txt.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/modes/nexus-modes/local-fusion.json`: other evidence
- `artifacts/modes/nexus-modes/local-smart.json`: other evidence
- `artifacts/modes/nexus-modes/local-warm.json`: other evidence
- `artifacts/modes/nexus-modes/status.json`: other evidence
- `artifacts/modes/r9-proxy-smoke.txt`: other evidence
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

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_070559Z_router9_311e1e0-5`
