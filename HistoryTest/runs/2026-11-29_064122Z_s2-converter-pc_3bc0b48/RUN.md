# 2026-11-29_064122Z_s2-converter-pc_3bc0b48 — Windows PC: S2 converter with nexus-s2-converter.exe (still failing: hidden console)

- **Date (UTC) / duration:** 2026-11-29T06:41:22Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3bc0b48ebacda0a00bd06829b666611c172a3f6a / claude/project-thread-yvsmdq
- **Area / components under test:** s2-converter-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Second Windows run of the S2 sandboxed PyTorch converter after the env-var and small-binary fixes

## How it was run

Remote Control, detached worktree, cargo build --release, live_torch_convert_real.py

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

16/22 failed with STATUS_DLL_INIT_FAILED; cause found (CREATE_NO_WINDOW -> conhost child blocked by the job); a diagnostic patch passed 26/26 but is not this commit

passed 6, failed 16, skipped not counted.

## Failures and analysis

every converter case exit -1073741502

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `3bc0b48ebacd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_run2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_064122Z_s2-converter-pc_3bc0b48`
