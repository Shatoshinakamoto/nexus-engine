# 2026-12-06_070559Z_router9_311e1e0-3 — Slow model load (75 s simulated): 9router load/abort loop vs nexus-router9 preload + heartbeats

- **Date (UTC) / duration:** 2026-12-06T07:05:59Z / not recorded
- **Requested by / task or thread:** port-9router-routing
- **Commit / branch / PR:** 311e1e0a3b76d2e1bb763c9e80ae38788a4a1dd5 / not recorded
- **Area / components under test:** router9 (e2e test)
- **Machine:** cloud container

## What was tested and why

Reproduce the 'models load, stop, load, stop, no status' report.

## How it was run

tap.py delays Ollama responses by 75 s (as a big cold model would); one chat request through each router.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9router: 'Upstream did not send response headers within 60000 ms' 6 times, model lock 30 s, error after 6 min 40 s (excerpt of its log). NEXUS: one preload, 16 heartbeat comments to the client, answer at 77 s.

passed 1, failed 1, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

NEXUS completes with status; 9router behaviour reproduced.

## How to reproduce

tap.py --delay 75, then one request to each router.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/slow/9router-slowload-excerpt.log`: other evidence
- `artifacts/slow/nexus-slowload/stream.txt`: other evidence
- `artifacts/slow/nexus-slowload/tap.jsonl`: other evidence
- `artifacts/slow/nexus-slowload/time.txt`: other evidence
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

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_070559Z_router9_311e1e0-3`
