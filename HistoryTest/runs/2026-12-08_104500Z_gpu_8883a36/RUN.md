# 2026-12-08_104500Z_gpu_8883a36 — FM-PC-XI-4: CAP-436 GPU Q8 probe on RX 7900 XT (Vulkan)

- **Date (UTC) / duration:** 2026-12-08T10:45:00Z / not recorded
- **Requested by / task or thread:** single PC pass 2026-12
- **Commit / branch / PR:** 8883a36293d00556e877597638d8ade49f95d8cf / not recorded
- **Area / components under test:** gpu (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

with_gpu_q8 on one tensor of a synthetic Q8_0 model; probe must pass and GPU matvecs must match CPU

## How it was run

runtime_integration experimental_q8_gpu_forward_matches_cpu_over_multiple_tokens --ignored, through gpu_safety (Vulkan+DX12 only, 1.5 s waits), external 120 s kill timer; adapter list before: one adapter, RX 7900 XT Vulkan

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Pass in 0.61 s: GPU logits match CPU within 1e-4 over 4 tokens, gpu_q8_matvecs 3 then 4, no CAP-436 probe-failure line, so gpu_q8_probe_failure() is None. No display-driver events in the System log in the 10 minutes after.

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `8883a36293d0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/xi4-gpu-q8.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_104500Z_gpu_8883a36`
