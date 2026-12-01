# 2026-12-01_153100Z_runtime-cube_a179ac3 — RCR-14 benchmark matrix on the owner's PC (Ryzen 9 5900X, llama3.2:1b q8_0)

- **Date (UTC) / duration:** 2026-12-01T15:31:00Z / not recorded
- **Requested by / task or thread:** RCR-14 benchmarks
- **Commit / branch / PR:** a179ac34fe4467d31c7dd12bce4907ea6f58bf14 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Same matrix as the cloud run: served path 1/4/8/12 sessions with injection and undo, and the slice axis at 8 sessions.

## How it was run

Detached worktree on A:, CARGO_TARGET_DIR on A:. Model: Ollama llama3.2:1b GGUF compiled to q8_0 .nexus (1,318,576,768 bytes, sha256 5354A92C...3436). serve_bench MODEL n 64 8 for n in 1 4 8 12; cube_bench whole 8 16; NEXUS_MATVEC_THREADS=1 cube_bench pipeline 8 16 s for s in 2 4 8. Hardware: AMD Ryzen 9 5900X, 12 cores / 24 threads, 95.9 GB RAM.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Served: 10.5 / 26.5 / 33.4 / 37.0 tok/s at 1/4/8/12 sessions (8.0 to 28.1 tok/s per GB); inter-token p50 168 / 121 / 182 / 245 ms; injection p50 191 to 713 ms; undo p50 122 to 238 ms; KV fragmentation average 14.2 %. Slice axis: whole 46.4 tok/s, pipeline 14.8 / 20.7 / 23.3 at 2/4/8 slices; whole pass best; identical ids in every mode.

passed 8, failed 0, skipped not counted.

## Failures and analysis

A first pass used the model file from the earlier RCR-10 run (A:\nexus-tests\cube\model-q8.nexus). After one good run every load was refused by the runtime's payload SHA-256 check. A fresh compile from the same GGUF differs from that file in exactly one byte (offset 1,186,873,468: 0x28 vs 0x20, one flipped bit) with no write to the file since 04:39: a silent storage or memory fault on the PC, correctly refused. The damaged file was kept on A: for diagnosis; the results above are from the fresh copy, whose hash was unchanged after the matrix.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `a179ac34fe44` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bench_pc.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_153100Z_runtime-cube_a179ac3`
