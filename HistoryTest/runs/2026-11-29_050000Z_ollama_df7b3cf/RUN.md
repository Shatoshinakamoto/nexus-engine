# 2026-11-29_050000Z_ollama_df7b3cf — 612B local-models linked .nxm: create, verify, slice-load every component

- **Date (UTC) / duration:** 2026-11-29T05:00:00Z / not recorded
- **Requested by / task or thread:** Big-model 600B .nxm thread
- **Commit / branch / PR:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Area / components under test:** ollama (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Combine 21 local GGUF models (612.0B params, 377.2 GB) into one .nxm v2.1 linked composite, verify every byte, and load each component with the budgeted slice loader. Local model names are removed (owner rule).

## How it was run

composite-create with --root for the Ollama and LM Studio stores; composite-verify --verify-linked; slice-run --component local-NN --budget auto --auto-fraction 0.4 --workers 6 --sweeps 1

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b (owner PC)` on 2026-11-30T03:53:56Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

create 9m06s; verify valid 21/21 blobs 11m12s; 21/21 components full coverage, no non-finite values, budget never exceeded, ~12 min, peak private 8.7 GB

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

every check passed

## How to reproduce

docs/qa/real-run/w8-600b.md items 1-3

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/local-612b/local__runs__slice-local-01.json`: log of the run
- `logs/local-612b/local__runs__slice-local-01.log`: log of the run
- `logs/local-612b/local__runs__slice-local-02.json`: log of the run
- `logs/local-612b/local__runs__slice-local-02.log`: log of the run
- `logs/local-612b/local__runs__slice-local-03.json`: log of the run
- `logs/local-612b/local__runs__slice-local-03.log`: log of the run
- `logs/local-612b/local__runs__slice-local-04.json`: log of the run
- `logs/local-612b/local__runs__slice-local-04.log`: log of the run
- `logs/local-612b/local__runs__slice-local-05.json`: log of the run
- `logs/local-612b/local__runs__slice-local-05.log`: log of the run
- `logs/local-612b/local__runs__slice-local-06.json`: log of the run
- `logs/local-612b/local__runs__slice-local-06.log`: log of the run
- `logs/local-612b/local__runs__slice-local-07.json`: log of the run
- `logs/local-612b/local__runs__slice-local-07.log`: log of the run
- `logs/local-612b/local__runs__slice-local-08.json`: log of the run
- `logs/local-612b/local__runs__slice-local-08.log`: log of the run
- `logs/local-612b/local__runs__slice-local-09.json`: log of the run
- `logs/local-612b/local__runs__slice-local-09.log`: log of the run
- `logs/local-612b/local__runs__slice-local-10.json`: log of the run
- `logs/local-612b/local__runs__slice-local-10.log`: log of the run
- `logs/local-612b/local__runs__slice-local-11.json`: log of the run
- `logs/local-612b/local__runs__slice-local-11.log`: log of the run
- `logs/local-612b/local__runs__slice-local-12.json`: log of the run
- `logs/local-612b/local__runs__slice-local-12.log`: log of the run
- `logs/local-612b/local__runs__slice-local-13.json`: log of the run
- `logs/local-612b/local__runs__slice-local-13.log`: log of the run
- `logs/local-612b/local__runs__slice-local-14.json`: log of the run
- `logs/local-612b/local__runs__slice-local-14.log`: log of the run
- `logs/local-612b/local__runs__slice-local-15.json`: log of the run
- `logs/local-612b/local__runs__slice-local-15.log`: log of the run
- `logs/local-612b/local__runs__slice-local-16.json`: log of the run
- `logs/local-612b/local__runs__slice-local-16.log`: log of the run
- `logs/local-612b/local__runs__slice-local-17.json`: log of the run
- `logs/local-612b/local__runs__slice-local-17.log`: log of the run
- `logs/local-612b/local__runs__slice-local-18.json`: log of the run
- `logs/local-612b/local__runs__slice-local-18.log`: log of the run
- `logs/local-612b/local__runs__slice-local-19.json`: log of the run
- `logs/local-612b/local__runs__slice-local-19.log`: log of the run
- `logs/local-612b/local__runs__slice-local-20.json`: log of the run
- `logs/local-612b/local__runs__slice-local-20.log`: log of the run
- `logs/local-612b/local__runs__slice-local-21.json`: log of the run
- `logs/local-612b/local__runs__slice-local-21.log`: log of the run
- `logs/local-612b/local__runs__verify.log`: log of the run
- `logs/local-612b/logs__local-composite-create.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_050000Z_ollama_df7b3cf`
