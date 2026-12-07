# 2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c — SmolVLM-256M: patch-level reuse inside the SigLIP encoder, static and moving clips

- **Date (UTC) / duration:** 2026-12-07T09:06:43Z / 2400.0 s
- **Requested by / task or thread:** NNS-11 patch reuse
- **Commit / branch / PR:** 2a5c81cfc59e0150a62dc85230b1087439f506ce / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-tokens-real (eval test)
- **Machine:** cloud container

## What was tested and why

Whether recomputing only changed patches inside the vision encoder (gated Q/K/V and MLP, full attention) saves time without changing results, on a static-camera clip and a moving one.

## How it was run

SmolVLM-256M-Instruct Q8_0 + f16 mmproj (fetch_models.py smolvlm-256m-gguf). Clips: Big Buck Bunny 10 s 360p (sha256 77145c94...2016, CC BY 3.0, not committed) at 10 fps (100 frames); static: one BBB frame with a 40x40 red box moving 20 px per frame (30 frames, made with ffmpeg overlay). tests/nns_token_reuse_real.rs, tolerances 0.02-0.2, captions 16 greedy tokens. An earlier version (gate on block input only, no full attention) was also run: logs static.log / bbb10.log.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Final version, static clip (full 54.8 s): tol 0.02 58.7 % rows, 1.18x, cosine 0.9996, captions 23/30; 0.05 34.9 %, 1.49x, 0.9982, 22/30; 0.1 17.4 %, 1.74x, 0.9932, 10/30; 0.2 7.4 %, 1.85x, 0.9826, 1/30. BBB 10 fps (full 155.7 s): 0.05 97.3 %, 0.94x, 0.9995, 92/100; 0.1 84.3 %, 1.08x, 0.9960, 66/100. Identical-frame check passed (exact, nothing recomputed). First version: static 18x faster on identical frames but cosine 0.96 and captions 2/30 once the box moved (changes could not spread), so it was replaced.

passed 1, failed not counted, skipped not counted; duration 2400.0 s.

## Failures and analysis

Negative result: no tolerance gives a useful speed-up with unchanged captions. BBB tol 0.2 row not measured (two container restarts stopped the run).

## Verdict: partial

No reason recorded.

## How to reproduce

NEXUS_NNS_FRAME_MODELS=<SmolVLM gguf> NEXUS_NNS_FRAMES=<frames> NEXUS_NNS_TOKEN_TOLS=0.02,0.05,0.1,0.2 cargo test --release -p nexus-runtime --test nns_token_reuse_real -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bbb10.log`: log of the run
- `logs/bbb10b.log`: log of the run
- `logs/static.log`: log of the run
- `logs/static2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/bbb10.out`: result file
- `results/static.out`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c`
