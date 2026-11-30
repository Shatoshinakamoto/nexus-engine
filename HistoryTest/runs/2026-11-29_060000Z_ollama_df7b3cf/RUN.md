# 2026-11-29_060000Z_ollama_df7b3cf — Size ladder run 1 (7.6B-20.9B): linked and native .nxm conversion, sliced loads

- **Date (UTC) / duration:** 2026-11-29T06:00:00Z / not recorded
- **Requested by / task or thread:** Big-model 600B .nxm thread
- **Commit / branch / PR:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Area / components under test:** ollama (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Five local models: linked .nxm create/verify, native compile-nxm, automatic-budget full-decode sliced load, pressure run.

## How it was run

bench_sizes.py driver with Measure-Run.ps1 (peak private memory, 60 GB cap)

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\bench (owner PC)` on 2026-11-30T03:54:07Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

linked create/verify and auto loads pass on all 5

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

native compile-nxm failed on all (F2 extension sniffing, fixed); retry on 7.6B passed 80 GB of RAM after 40 min and was stopped (F5, open); 7.6B pressure run shredded a slice to 2 KiB (F4, fixed); timings contaminated by a concurrent fuse

## Verdict: partial

native conversion fails; numbers not usable as benchmarks

## How to reproduce

docs/qa/real-run/w8-600b.md item 14-15

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/size-ladder/bench__m07-convert-linked-create.err`: log of the run
- `logs/size-ladder/bench__m07-convert-linked-create.out`: log of the run
- `logs/size-ladder/bench__m07-convert-linked-verify.err`: log of the run
- `logs/size-ladder/bench__m07-convert-linked-verify.out`: log of the run
- `logs/size-ladder/bench__m07-convert-native-q8.err`: log of the run
- `logs/size-ladder/bench__m07-convert-native-q8.out`: log of the run
- `logs/size-ladder/bench__m07-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder/bench__m07-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder/bench__m07-slice-pressure.err`: log of the run
- `logs/size-ladder/bench__m07-slice-pressure.out`: log of the run
- `logs/size-ladder/bench__m07__slice-auto.json`: log of the run
- `logs/size-ladder/bench__m07__slice-pressure.json`: log of the run
- `logs/size-ladder/bench__m18-convert-linked-create.err`: log of the run
- `logs/size-ladder/bench__m18-convert-linked-create.out`: log of the run
- `logs/size-ladder/bench__m18-convert-linked-verify.err`: log of the run
- `logs/size-ladder/bench__m18-convert-linked-verify.out`: log of the run
- `logs/size-ladder/bench__m18-convert-native-q8.err`: log of the run
- `logs/size-ladder/bench__m18-convert-native-q8.out`: log of the run
- `logs/size-ladder/bench__m18-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder/bench__m18-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder/bench__m18-slice-pressure.err`: log of the run
- `logs/size-ladder/bench__m18-slice-pressure.out`: log of the run
- `logs/size-ladder/bench__m18__slice-auto.json`: log of the run
- `logs/size-ladder/bench__m18__slice-pressure.json`: log of the run
- `logs/size-ladder/bench__m19-convert-linked-create.err`: log of the run
- `logs/size-ladder/bench__m19-convert-linked-create.out`: log of the run
- `logs/size-ladder/bench__m19-convert-linked-verify.err`: log of the run
- `logs/size-ladder/bench__m19-convert-linked-verify.out`: log of the run
- `logs/size-ladder/bench__m19-convert-native-q8-retry.err`: log of the run
- `logs/size-ladder/bench__m19-convert-native-q8-retry.out`: log of the run
- `logs/size-ladder/bench__m19-convert-native-q8.err`: log of the run
- `logs/size-ladder/bench__m19-convert-native-q8.out`: log of the run
- `logs/size-ladder/bench__m19-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder/bench__m19-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder/bench__m19-slice-pressure.err`: log of the run
- `logs/size-ladder/bench__m19-slice-pressure.out`: log of the run
- `logs/size-ladder/bench__m19__slice-auto.json`: log of the run
- `logs/size-ladder/bench__m47-convert-linked-create.err`: log of the run
- `logs/size-ladder/bench__m47-convert-linked-create.out`: log of the run
- `logs/size-ladder/bench__m47-convert-linked-verify.err`: log of the run
- `logs/size-ladder/bench__m47-convert-linked-verify.out`: log of the run
- `logs/size-ladder/bench__m47-convert-native-q8.err`: log of the run
- `logs/size-ladder/bench__m47-convert-native-q8.out`: log of the run
- `logs/size-ladder/bench__m47-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder/bench__m47-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder/bench__m47-slice-pressure.err`: log of the run
- `logs/size-ladder/bench__m47-slice-pressure.out`: log of the run
- `logs/size-ladder/bench__m47__slice-auto.json`: log of the run
- `logs/size-ladder/bench__m47__slice-pressure.json`: log of the run
- `logs/size-ladder/bench__m48-convert-linked-create.err`: log of the run
- `logs/size-ladder/bench__m48-convert-linked-create.out`: log of the run
- `logs/size-ladder/bench__m48-convert-linked-verify.err`: log of the run
- `logs/size-ladder/bench__m48-convert-linked-verify.out`: log of the run
- `logs/size-ladder/bench__m48-convert-native-q8.err`: log of the run
- `logs/size-ladder/bench__m48-convert-native-q8.out`: log of the run
- `logs/size-ladder/bench__m48-slice-auto-fulldecode.err`: log of the run
- `logs/size-ladder/bench__m48-slice-auto-fulldecode.out`: log of the run
- `logs/size-ladder/bench__m48-slice-pressure.err`: log of the run
- `logs/size-ladder/bench__m48-slice-pressure.out`: log of the run
- `logs/size-ladder/bench__m48__slice-auto.json`: log of the run
- `logs/size-ladder/bench__m48__slice-pressure.json`: log of the run
- `logs/size-ladder/bench__results.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_060000Z_ollama_df7b3cf`
