# 2026-12-02_031536Z_runtime-nns-frames-real_9092b04 — NNS-11 near-duplicate frame reuse: SmolVLM-256M, Big Buck Bunny 10 s clip

- **Date (UTC) / duration:** 2026-12-02T03:15:36Z / not recorded
- **Requested by / task or thread:** NNS-11 delta reuse
- **Commit / branch / PR:** 9092b04f / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-frames-real (eval test)
- **Machine:** cloud container

## What was tested and why

How many video frames reuse a neighbour's soft tokens at each patch tolerance, time saved, token similarity and whether short greedy captions change.

## How it was run

Cloud, 4 vCPU. Clip: Big Buck Bunny 10 s 360p test file (CC BY 3.0 Blender Foundation; sha256 77145c94c11f3754207499158df22406e1fe7635553c1c86dc5e881dfeb32016; not committed), frames extracted with ffmpeg -vf fps=2 (20 frames) and fps=10 (100 frames), 640x360 PNG. Model SmolVLM-256M-Instruct Q8_0 + f16 mmproj (scripts/real/fetch_models.py smolvlm-256m-gguf). Test tests/nns_frame_reuse_real.rs; captions: 'Describe this picture in one short sentence.', 16 greedy tokens.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2 fps, tolerances 2/4/8: 0 of 20 frames reused (every frame has a patch that moved by 19-25 on average). 10 fps (all encoded 147.2 s): tol 8 reused 0/100; tol 16 reused 30/100, 1.36x, token cosine min 0.960 (mean of reused 0.985), captions same 83/100 (differences are word order or one noun); tol 32 reused 82/100, 5.50x, cosine min 0.940, captions same 35/100.

passed 2, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_NNS_FRAME_TOLS=8,16,32 NEXUS_NNS_FRAME_MODELS=<SmolVLM gguf> NEXUS_NNS_FRAMES=<frames folder> cargo test --release -p nexus-runtime --test nns_frame_reuse_real -- --nocapture

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/smol10.log`: log of the run
- `logs/smol2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_031536Z_runtime-nns-frames-real_9092b04`
