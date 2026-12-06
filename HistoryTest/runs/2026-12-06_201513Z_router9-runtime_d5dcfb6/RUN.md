# 2026-12-06_201513Z_router9-runtime_d5dcfb6 — NEXUS runtime as a 9router provider (live, Qwen2.5 0.5B GGUF)

- **Date (UTC) / duration:** 2026-12-06T20:15:13Z / not recorded
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** d5dcfb6e56834bd89a9f7a703e82f774fe5f6e62 / not recorded
- **Area / components under test:** router9-runtime (e2e test)
- **Machine:** cloud container

## What was tested and why

First live run of the registry's nexus-runtime provider through nexus-router9: auto-fill (discover + model list), direct chat, a fallback combo, streaming. Also OSV.dev check of the router's dependency tree.

## How it was run

Cloud box, 4 vCPU. nexus-runtime serve (release) on 127.0.0.1:11436 with qwen2.5-0.5b-instruct-q8_0.gguf (fetch id qwen2.5-0.5b-instruct-gguf, direct load); nexus-router9 on 127.0.0.1:20129 with provider nexus-runtime (format ollama) and combo nexus-only (fallback). ask.py sends 3 chats. OSV querybatch for the 119 crates of cargo tree -p nexus-router9.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Before the fix: 503 'not installed' (runtime /api/show 404 for direct models), then 503 'answer was not JSON' (runtime /api/generate needs prompt). After: direct 'Tokyo.' 0.57 s; combo '12 times 12 is 144.' 0.94 s; stream 3 chunks 'Sure! Here are the numbers from 1 to 5...' 1.27 s. Discover: nexus-runtime up, others down. /api/models listed the model. OSV: 119 crates, 0 advisories. Unit tests 31/31, clippy clean.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Two router faults found and fixed in this commit. Runtime gap reported to its thread: /api/show does not describe direct-load models.

## Verdict: pass

Runtime works as a 9router provider end to end after the fix.

## How to reproduce

Start nexus-runtime serve with the GGUF in --models-dir, start nexus-router9 with the config in input, python3 ask-rt.py out.json.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ask-rt.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/u4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out/chat-nexus-only.json`: result file
- `results/out/chat-nexus-runtime_qwen2.5-0.5b-instruct-q8_0.json`: result file
- `results/out/chat-stream.txt`: result file
- `results/out/discover.json`: result file
- `results/out/models.json`: result file
- `results/out/osv-router9-deps.json`: result file
- `results/out/router.log`: result file
- `results/out/router9-nexus-runtime.json`: result file
- `results/out/router9.json`: result file
- `results/out/rt.log`: result file
- `results/out/time-nexus-only.txt`: result file
- `results/out/time-nexus-runtime_qwen2.5-0.5b-instruct-q8_0.txt`: result file
- `results/out/time-stream.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201513Z_router9-runtime_d5dcfb6`
