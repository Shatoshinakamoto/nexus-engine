# 2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2 — NNS-11 near-duplicate frame reuse: Qwen2-VL 2B, Big Buck Bunny 2 fps

- **Date (UTC) / duration:** 2026-12-02T03:15:36Z / not recorded
- **Requested by / task or thread:** NNS-11 delta reuse
- **Commit / branch / PR:** 9092b04f / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-frames-real (eval test)
- **Machine:** cloud container

## What was tested and why

Frame reuse on a dynamic-resolution vision model (Qwen2-VL), same clip at 2 frames per second.

## How it was run

Cloud, 4 vCPU. Qwen2-VL-2B-Instruct Q8_0 + f16 mmproj (qwen2-vl-2b-gguf). Same 20 frames as the SmolVLM 2 fps run; tolerances 16, 24, 32.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All 20 encoded 185.3 s. tol 16: 0 reused; tol 24: 2/20, 1.08x, captions same 18/20; tol 32: 7/20, 1.47x, captions same 14/20. Token cosine of reused frames about 0.63 (Qwen2-VL tokens are per patch, so a shifted picture lines up badly), though most captions stay close.

passed 1, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_NNS_FRAME_TOLS=16,24,32 NEXUS_NNS_FRAME_MODELS=<Qwen2-VL gguf> NEXUS_NNS_FRAMES=<2 fps frames> cargo test --release -p nexus-runtime --test nns_frame_reuse_real -- --nocapture

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/qwen2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2`
