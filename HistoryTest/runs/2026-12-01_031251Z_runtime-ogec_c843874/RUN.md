# 2026-12-01_031251Z_runtime-ogec_c843874 — OGEC-4 MusicGen streaming: first-audio latency and stream fidelity, real musicgen-small, CPU

- **Date (UTC) / duration:** 2026-12-01T03:12:51Z / 766.9 s
- **Requested by / task or thread:** OGEC-4
- **Commit / branch / PR:** c8438748955aae5abad8cfac617f83f8a1349720 / not recorded
- **Area / components under test:** runtime-ogec (eval test)
- **Machine:** cloud container

## What was tested and why

Spec 3.3 streaming audio and claim OGEC-C6 (first audio fast): time to the first audio chunk vs the whole clip, total time, and how close the joined chunked stream is to the one-shot codec decode (SNR), for several chunk / left-context / lookahead plans; plus a cancel run that stops after the first chunk.

## How it was run

facebook/musicgen-small (CC-BY-NC, licence opt-in by the owner 2026-12-01), native candle CPU, 8 s clips, seed 42, temperature 1.0, top-k 250, two fixed prompts. Plans in 20 ms frames chunk:context:lookahead = 25:0:0, 25:25:3, 25:100:5, 50:150:5. The token stream is identical across runs (same seed), so SNR isolates the decode difference. 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 766.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release -p nexus-runtime --example ogec_music_stream; target/release/examples/ogec_music_stream <musicgen-small> <out> 8 42 25:0:0,25:25:3,25:100:5,50:150:5 -- <prompts>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/stdout.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_031251Z_runtime-ogec_c843874`
