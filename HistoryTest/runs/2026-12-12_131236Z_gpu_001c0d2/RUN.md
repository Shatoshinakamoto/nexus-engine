# 2026-12-12_131236Z_gpu_001c0d2 — FM-PC-XII-3 to 6 texture tests: shader does not compile; pass with a local rename

- **Date (UTC) / duration:** 2026-12-12T13:12:36Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 001c0d2c1 / not recorded
- **Area / components under test:** gpu (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Domain XII GPU texture-to-tensor tests.

## How it was run

Committed code first, then an uncommitted rename of the WGSL field patch to patch_px in fourth_mode_gpu_texture.rs (diff stored), reverted afterwards.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Committed code: xii_gpu_col16_t4 fails. With the rename: cap470 1, ext_t7 9, deep_t4 8, col16_t4 1, all pass, no display events. CAP-470 ms per frame on Vulkan: 64x48 15.72, 128x64 4.48, 256x256 5.26, 1024x512 9.68.

passed 0, failed 1, skipped 0.

## Failures and analysis

wgpu 30 rejects the shader: name patch is a reserved keyword. Product fault in the committed code. Counts are for the committed code; the other texture tests were not run on it because they share the shader.

## Verdict: fail

Committed shader does not compile.

## How to reproduce

Check out commit `001c0d2c1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/texture-shader-rename.diff`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fix-cap470.log`: log of the run
- `logs/fix-col16-t4.log`: log of the run
- `logs/fix-ext-t7.log`: log of the run
- `logs/fix-t4.log`: log of the run
- `logs/gpu-batch3.txt`: log of the run
- `logs/xii5.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131236Z_gpu_001c0d2`
