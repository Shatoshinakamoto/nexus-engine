# 2026-11-29_144712Z_grow_b2856d6 — PC: 603B grown MoE answers correctly with --no-repack (mmap from A:)

- **Date (UTC) / duration:** 2026-11-29T14:47:12Z / not recorded
- **Requested by / task or thread:** grow-nxm-models thread
- **Commit / branch / PR:** b2856d6 / claude/project-thread-jh4n8n
- **Area / components under test:** grow (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Answer probe of the 603B Coder-32B x22 MoE (run 2026-11-29_142851Z), which failed to load with llama.cpp CPU repack. This run keeps the weights memory-mapped from A: so the model fits a 96 GB RAM PC.

## How it was run

Copy of tests/real/production/live_grow_probe.py on A: (first two questions only, request timeout 3600 s, server stderr logged). llama-server (LM Studio bundled llama.cpp win-x86_64-vulkan-avx2 2.83.0 backend, under %USERPROFILE%) -m A:\nexus-tests\grow\big\coder32-x22-moe.gguf --host 127.0.0.1 --port 18093 -c 512 -t 8 --device none -ngl 0 --no-repack. Memory sampled every 10 s. Logs stay on the PC (A:\nexus-tests\grow\big\norepack.*).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 0, 12 min 27 s. Load 131.3 s. 2/2 correct: '391' and 'The capital of France is Paris.' Speed 0.07 tokens/s generation, about 0.08-0.09 tokens/s prompt (Q1 359 s total, Q2 239 s). Peak working set 84,930,719,744 B (79.1 GiB, mapped pages); peak private memory 1,545,859,072 B (1.44 GiB). A: free space unchanged apart from logs (about 139 KB).

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `b2856d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_144712Z_grow_b2856d6`
