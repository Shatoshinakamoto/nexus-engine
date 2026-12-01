# 2026-12-01_145739Z_runtime-diffusion_632b2e8 — Diffusion pre-step skip hook on real SD 2.1-base, plus image library tests (rerun after compile fix)

- **Date (UTC) / duration:** 2026-12-01T14:57:39Z / 423.4 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-7, NNS-7 support)
- **Commit / branch / PR:** 632b2e8f3d32a2bdba71fca53d4e86e2de254b12 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-diffusion (integration test)
- **Machine:** cloud container

## What was tested and why

New SkipHook / generate_with_hooks for the NNS-7 step cache: skipping must reuse the previous guided prediction, never run at step 0, and no skip must equal the plain path. Library image tests check nothing else moved. Rerun of 2026-12-01_145349Z_runtime-diffusion_632b2e8, which did not compile.

## How it was run

Real SD 2.1-base (NEXUS_REAL_SD2_DIR), 256 x 256, 4 DDIM steps, guidance 7.5, seed 42. Only the new test of sd_multistep_real runs (the full-picture test takes over 30 minutes and is unchanged).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 1 (tests); exit code 0; duration 423.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `632b2e8f3d32` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_145739Z_runtime-diffusion_632b2e8`
