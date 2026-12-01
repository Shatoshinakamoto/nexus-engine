# 2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11 — NNS-7 diffusion step cache on SD 2.1-base, 512 px, 20 DDIM steps

- **Date (UTC) / duration:** 2026-12-01T16:52:46Z / 5014.0 s
- **Requested by / task or thread:** NNS-7 step cache
- **Commit / branch / PR:** 9cc7e110 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-stepcache-real (eval test)
- **Machine:** cloud container

## What was tested and why

How much time the diffusion step cache saves and how close its pictures stay to the same request without it. Three fixed prompts and seeds; off (reference) versus every=2, every=3, adaptive=0.1, adaptive=0.2, adaptive=0.3. Also checks that off gives exactly the pixels of generate.

## How it was run

Cloud container, 4 vCPU, CPU only, release build. SD 2.1-base diffusers folder (fetched with scripts/real/fetch_models.py fetch sd21-base, weights not committed). 512 x 512, 20 DDIM steps, guidance 7.5, empty negative prompt. Test crates/nexus-runtime/tests/nns_step_cache_real.rs. PSNR and mean absolute pixel difference (0-255) against off. artifacts/step-cache-sheet.jpg: rows = prompts, columns = off, every=2, every=3, adaptive=0.1, 0.2, 0.3.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Mean over 3 prompts (off about 435 s per picture): every=2 1.56x, 8/20 skipped, PSNR 24.6 dB, MAD 12.2; every=3 2.00x, 11 skipped, 23.0 dB, 13.6; adaptive=0.1 1.95x, 10.7 skipped, 25.7 dB, 10.8; adaptive=0.2 2.28x, 12.3 skipped, 22.6 dB, 15.7; adaptive=0.3 2.45x, 13 skipped, 21.0 dB, 18.0. All settings keep the layout and subject. Visible defects by eye: adaptive=0.3 adds a faint red ghost behind the apple; adaptive=0.2 and 0.3 add a small table to the reading room. adaptive=0.1 gives the best quality for its speed. off == generate pixels: checked. 1 test passed.

passed 1, failed 0, skipped not counted; duration 5014.0 s.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_REAL_SD2_DIR=<sd21-base folder> NEXUS_SD2_OUT=<folder> cargo test --release -p nexus-runtime --test nns_step_cache_real -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/step-cache-sheet.jpg`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11`
