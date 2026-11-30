# 2026-11-30_071932Z_runtime-vision_d81e3f5 — NRT-1 native Gemma 3 vision: real pictures through nexus-runtime serve

- **Date (UTC) / duration:** 2026-11-30T07:19:32Z / 771.6 s
- **Requested by / task or thread:** Build full native NEXUS runtime
- **Commit / branch / PR:** d81e3f56625ab5ae0c051bc1acb152d1f74e8045 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-vision (e2e test)
- **Machine:** cloud container

## What was tested and why

Gemma 3 4B (Ollama gemma3:4b, q8_0 .nexus with its projector) sees pictures natively in NEXUS: SigLIP encoder + projector in-process, OpenAI data URLs and Ollama images; no Ollama or llama.cpp involved

## How it was run

nexus-ollama compile gemma3:4b --policy q8_0; python3 -I tests/real/runtime/test_vision_real.py with NEXUS_VISION_MODEL, NEXUS_VISION_PICTURES (coco.png 640x480, bee.png 1024x683 from huggingface/documentation-images), NEXUS_REAL_REQUIRE=1; 4 vCPU cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 771.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d81e3f56625a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_071932Z_runtime-vision_d81e3f5`
