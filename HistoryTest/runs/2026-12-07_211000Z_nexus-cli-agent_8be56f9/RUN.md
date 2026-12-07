# 2026-12-07_211000Z_nexus-cli-agent_8be56f9 — CLI-4 live typing and CLI-7 auto pick (Qwen2.5-Coder 7B)

- **Date (UTC) / duration:** 2026-12-07T21:10:00Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-4, CLI-7)
- **Commit / branch / PR:** 8be56f9afaa39cbf41e79868d852e7c9118c21d3 / not recorded
- **Area / components under test:** nexus-cli-agent (e2e test)
- **Machine:** cloud container

## What was tested and why

CLI-4: a line typed while the answer streams reaches the running answer on the native runtime. CLI-7: --auto picks a fitting model, measures it, caches the pick.

## How it was run

agdrive_live.py types 'The greeting must be exactly: Hola, NEXUS' 2 s after the first stream starts; task asks for a hello.py greeting. Then nexus --auto twice (second uses the cache).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Live: [sent context] then the model wrote print("Hola, NEXUS"); step record carries the typed line. Auto: 7 GiB free of 15 (the runtime already held the 7B), 2 of 2 models fit, coder 7B picked at 2.4 tokens/s, maxTokens 2048, warm on; second run cached=true.

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

see logs

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/agdrive_live.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/auto1.log.txt`: log of the run
- `logs/auto2.log.txt`: log of the run
- `logs/live.log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211000Z_nexus-cli-agent_8be56f9`
