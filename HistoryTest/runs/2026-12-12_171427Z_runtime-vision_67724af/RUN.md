# 2026-12-12_171427Z_runtime-vision_67724af — Pixtral 12B native vision: HF ids + float64 span + llama.cpp greedy answer

- **Date (UTC) / duration:** 2026-12-12T17:14:27Z / 174.9 s
- **Requested by / task or thread:** PRC-18 Pixtral (thread: Add more native model families)
- **Commit / branch / PR:** 67724af94b8b5f7b58596157ad4936d63def2a75 / not recorded
- **Area / components under test:** runtime-vision (integration test)
- **Machine:** cloud container

## What was tested and why

PRC-18: native Pixtral vision tower, projector, [IMG_BREAK] rows and Pixtral chat format on the real Pixtral 12B GGUF (Q4_K_M, direct load) with its pixtral mmproj (Q8_0).

## How it was run

Direct GGUF load with NEXUS_KQUANT_NATIVE=1. References: pixtral_ref.py (HF PixtralProcessor ids + PixtralVisionModel float64 on the mmproj weights, q/k permuted to HF layout) on shapes-384x256.png; llama.cpp llama-mtmd-cli greedy answer as an independent reference (see artifacts). Paths are relative to crates/nexus-runtime.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 174.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `67724af94b8b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/llamacpp-reference.txt`: other evidence
- `artifacts/pixtral_ref.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_171427Z_runtime-vision_67724af`
