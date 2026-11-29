# 2026-11-29_065038Z_s2-converter-pc_2673d17 — Windows PC: S2 sandboxed PyTorch converter under AppContainer + Job Object, 26/26

- **Date (UTC) / duration:** 2026-11-29T06:50:38Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2673d17d618e259b67ec0a24a95a25a27cc628e3 / claude/project-thread-yvsmdq
- **Area / components under test:** s2-converter-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

S2 sandboxed converter on Windows with the new AppContainer + Job Object profile and nexus-s2-converter.exe, on real TinyLLama-v0 (zip) and GPT-2 (legacy) checkpoints plus synthetic and hostile files

## How it was run

Remote Control, detached worktree at the exact commit, no code changes; cargo build --release; cargo test --lib sandboxed; live_torch_convert_real.py

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

26/26 pass; bit-exact vs official safetensors (83/83, 160/160); converted model generates the same text as the official one; hostile inputs refused; sandbox unit tests 8/8

passed 34, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `2673d17d618e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc_run3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_065038Z_s2-converter-pc_2673d17`
