# 2026-11-30_040000Z_ollama_df7b3cf — Size ladder run 2 on a quiet PC (6.9B-20.9B, LM Studio and Ollama)

- **Date (UTC) / duration:** 2026-11-30T04:00:00Z / not recorded
- **Requested by / task or thread:** Big-model 600B .nxm thread
- **Commit / branch / PR:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Area / components under test:** ollama (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Six local models: linked .nxm create/verify, full-decode sliced load (2 sweeps), pressure run with budget-shrink events.

## How it was run

bench_sizes2.py (native step removed), binary at commit df7b3cfc

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\bench2 (owner PC)` on 2026-11-30T03:54:07Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

24/24 steps exit 0; loads 0.56-1.12 GiB/s full decode, 1.0-2.7 GiB/s sample decode; decode ~0.3 G values/s per worker; budget-shrink recorded on every pressure run

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

all checks passed

## How to reproduce

docs/qa/real-run/w8-600b.md section 6

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/size-ladder-2/bench2__m19-convert-linked-create.err`: log of the run
- `logs/size-ladder-2/bench2__m19-convert-linked-create.out`: log of the run
- `logs/size-ladder-2/bench2__m19-convert-linked-verify.err`: log of the run
- `logs/size-ladder-2/bench2__m19-convert-linked-verify.out`: log of the run
- `logs/size-ladder-2/bench2__m19-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder-2/bench2__m19-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder-2/bench2__m19-slice-pressure.err`: log of the run
- `logs/size-ladder-2/bench2__m19-slice-pressure.out`: log of the run
- `logs/size-ladder-2/bench2__m19__slice-auto.json`: log of the run
- `logs/size-ladder-2/bench2__m19__slice-pressure.json`: log of the run
- `logs/size-ladder-2/bench2__m54-convert-linked-create.err`: log of the run
- `logs/size-ladder-2/bench2__m54-convert-linked-create.out`: log of the run
- `logs/size-ladder-2/bench2__m54-convert-linked-verify.err`: log of the run
- `logs/size-ladder-2/bench2__m54-convert-linked-verify.out`: log of the run
- `logs/size-ladder-2/bench2__m54-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder-2/bench2__m54-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder-2/bench2__m54-slice-pressure.err`: log of the run
- `logs/size-ladder-2/bench2__m54-slice-pressure.out`: log of the run
- `logs/size-ladder-2/bench2__m54__slice-auto.json`: log of the run
- `logs/size-ladder-2/bench2__m54__slice-pressure.json`: log of the run
- `logs/size-ladder-2/bench2__m59-convert-linked-create.err`: log of the run
- `logs/size-ladder-2/bench2__m59-convert-linked-create.out`: log of the run
- `logs/size-ladder-2/bench2__m59-convert-linked-verify.err`: log of the run
- `logs/size-ladder-2/bench2__m59-convert-linked-verify.out`: log of the run
- `logs/size-ladder-2/bench2__m59-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder-2/bench2__m59-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder-2/bench2__m59-slice-pressure.err`: log of the run
- `logs/size-ladder-2/bench2__m59-slice-pressure.out`: log of the run
- `logs/size-ladder-2/bench2__m59__slice-auto.json`: log of the run
- `logs/size-ladder-2/bench2__m59__slice-pressure.json`: log of the run
- `logs/size-ladder-2/bench2__m67-convert-linked-create.err`: log of the run
- `logs/size-ladder-2/bench2__m67-convert-linked-create.out`: log of the run
- `logs/size-ladder-2/bench2__m67-convert-linked-verify.err`: log of the run
- `logs/size-ladder-2/bench2__m67-convert-linked-verify.out`: log of the run
- `logs/size-ladder-2/bench2__m67-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder-2/bench2__m67-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder-2/bench2__m67-slice-pressure.err`: log of the run
- `logs/size-ladder-2/bench2__m67-slice-pressure.out`: log of the run
- `logs/size-ladder-2/bench2__m67__slice-auto.json`: log of the run
- `logs/size-ladder-2/bench2__m67__slice-pressure.json`: log of the run
- `logs/size-ladder-2/bench2__m72-convert-linked-create.err`: log of the run
- `logs/size-ladder-2/bench2__m72-convert-linked-create.out`: log of the run
- `logs/size-ladder-2/bench2__m72-convert-linked-verify.err`: log of the run
- `logs/size-ladder-2/bench2__m72-convert-linked-verify.out`: log of the run
- `logs/size-ladder-2/bench2__m72-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder-2/bench2__m72-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder-2/bench2__m72-slice-pressure.err`: log of the run
- `logs/size-ladder-2/bench2__m72-slice-pressure.out`: log of the run
- `logs/size-ladder-2/bench2__m72__slice-auto.json`: log of the run
- `logs/size-ladder-2/bench2__m72__slice-pressure.json`: log of the run
- `logs/size-ladder-2/bench2__m73-convert-linked-create.err`: log of the run
- `logs/size-ladder-2/bench2__m73-convert-linked-create.out`: log of the run
- `logs/size-ladder-2/bench2__m73-convert-linked-verify.err`: log of the run
- `logs/size-ladder-2/bench2__m73-convert-linked-verify.out`: log of the run
- `logs/size-ladder-2/bench2__m73-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder-2/bench2__m73-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder-2/bench2__m73-slice-pressure.err`: log of the run
- `logs/size-ladder-2/bench2__m73-slice-pressure.out`: log of the run
- `logs/size-ladder-2/bench2__m73__slice-auto.json`: log of the run
- `logs/size-ladder-2/bench2__m73__slice-pressure.json`: log of the run
- `logs/size-ladder-2/bench2__results.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_040000Z_ollama_df7b3cf`
