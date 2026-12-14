# 2026-12-13_233709Z_basalt-wave5_0f17d7e — BSL-17 picture prompts in the prefix cache: bit-identical reuse + SmolVLM-256M first-token timing

- **Date (UTC) / duration:** 2026-12-13T23:37:09Z / not recorded
- **Requested by / task or thread:** Plan Basalt speed optimizations (BSL-17)
- **Commit / branch / PR:** 0f17d7e1 / not recorded
- **Area / components under test:** basalt-wave5 (bench test)
- **Machine:** cloud container

## What was tested and why

BSL-17 (Basalt plan): NEXUS_PREFIX_MEDIA=1 caches prompts with pictures under a key that hashes each picture's content, so a follow-up about the same picture reuses its KV rows, a changed last picture reuses everything before it, and a reuse never ends inside a picture.

## How it was run

Synthetic: cargo test -p nexus-runtime --test bsl17_prefix_media (two pictures of 26 and 20 positions, cached vs uncached engine, logits after prefill compared bit for bit). Real: cargo run --release -p nexus-runtime --example bsl17_media_reuse -- SmolVLM-256M-Instruct-Q8_0.gguf red_circle.png green_square.png 3 (ggml-org GGUF + f16 mmproj, Apache-2.0, fetch_models.py smolvlm-256m-gguf; two generated 256x256 PNGs in results); per request: uncached engine vs engine with prefix cache + switch, 24 greedy tokens, 3 questions x 2 pictures x 3 reps.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Synthetic: switch off no reuse; same pictures + new question reuse 76 rows; changed last picture reuse 56 (exactly up to it); changed first picture reuse 21; logits bit-identical in every case. SmolVLM-256M: 18/18 replies identical with the switch on and off; follow-up requests (16 with reuse of 70-81 rows) time to first token median 267 ms off vs 14.5 ms on, total request median 1,950 vs 1,671 ms (the picture encoder output was already reused by NNS-4; this adds the language-model rows). Lib tests 1,432 pass; vision_native 4, mpi_inject_image 5 pass.

passed 1442, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `0f17d7e1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/arch/bsl17_media_reuse.rs`: result file
- `results/arch/green_square.png`: result file
- `results/arch/red_circle.png`: result file
- `results/arch/study.txt`: result file
- `results/arch/tests.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_233709Z_basalt-wave5_0f17d7e`
