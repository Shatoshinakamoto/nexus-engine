# 2026-12-12_153506Z_runtime-vision_a29bc40 — PRC-13: Gemma 3 pan-and-scan on real Gemma 3 4B (prompt ids vs HF Gemma3Processor, wide pictures)

- **Date (UTC) / duration:** 2026-12-12T15:35:06Z / 1179.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a29bc401 / not recorded
- **Area / components under test:** runtime-vision (integration test)
- **Machine:** cloud container

## What was tested and why

Opt-in pan-and-scan (NEXUS_GEMMA3_PAN_AND_SCAN=1): crop rule, prompt text and spans vs Hugging Face transformers 5.27.1 Gemma3Processor(do_pan_and_scan=True); answers on two wide pictures with and without crops.

## How it was run

cargo test --release -p nexus-runtime --test gemma3_pan_scan_real -- --nocapture with NEXUS_REAL_GEMMA3_VISION (ggml-org/gemma-3-4b-it-GGUF rev pinned in models.lock.json: Q4_K_M + mmproj f16, compiled --policy q8_0; Gemma licence opt-in per the 2026-11-29 test-input decision), NEXUS_PAS_REF (pas_ref.py output, tokenizer files from unsloth/gemma-3-4b-it), NEXUS_REAL_PICS (make_wide_pics.py). Run on the working tree that became commit a29bc401.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed (1179 s). Pan-and-scan prompt: 1074 ids identical to the reference (placeholder id differs: GGUF vocab has no <image_soft_token>; those rows are replaced by soft tokens). Plain prompt identical after the newline fix (earlier run failed on it: 107,108 vs 109). Wide pictures: colours 6/6 and words 6/6 with crops; also correct without crops on these synthetic pictures, so no quality gain is claimed.

passed 1, failed 0, skipped not counted; duration 1179.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a29bc401` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/make_wide_pics.py`: other evidence
- `artifacts/pas_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pas.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_153506Z_runtime-vision_a29bc40`
