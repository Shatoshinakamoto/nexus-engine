# 2026-11-29_061940Z_fuse-real_5b80e01 — Windows PC: real fuse (GGUF and safetensors) and first S2 converter run

- **Date (UTC) / duration:** 2026-11-29T06:19:40Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5b80e014c37bcd4f36bfdf1ce81d261cdea90c89 / claude/project-thread-yvsmdq
- **Area / components under test:** fuse-real (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Fuse job on real SmolLM2 models on the owner's Windows PC (linear GGUF Q8_0+Q4_K_M, linear and SLERP safetensors), convert to .nxm and chat; and the first Windows run of the S2 sandboxed PyTorch converter

## How it was run

Remote Control in a detached worktree; cargo build --release; live_fuse_real.py and live_torch_convert_real.py with NEXUS_REAL_MODELS=%USERPROFILE%\.cache\nexus-real-models

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Fuse 22/22 pass, fused models answer Paris. S2 converter on Windows failed at process start (error 203 env vars, then STATUS_DLL_INIT_FAILED from GUI/GL imports); fixed in 3bc0b48 and re-run separately.

passed 22, failed 1, skipped not counted.

## Failures and analysis

live_torch_convert_real.py: RR-S2-001 failed (CreateProcessW 203) and the script crashed on the empty output

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `5b80e014c37b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_run1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_061940Z_fuse-real_5b80e01`
