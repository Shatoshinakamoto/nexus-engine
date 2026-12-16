# 2026-12-16_004415Z_cpp-distributed_52a2fe4 — cpp-distributed

- **Date (UTC) / duration:** 2026-12-16T00:44:15Z / not recorded
- **Requested by / task or thread:** PRC-E-12 (llama.cpp-gated verified_model)
- **Commit / branch / PR:** 52a2fe413 / not recorded
- **Area / components under test:** cpp-distributed (build test)
- **Machine:** cloud container

## What was tested and why

Compile and run the llama.cpp-gated parts of verified_model (gguf_inference.cpp, ggml_stage.cpp, llama_adapter.cpp, gguf.cpp) with llama.cpp enabled, closing PRC-E-12 (PRC-D-06 follow-up)

## How it was run

MSVC/VS18 failed on llama-chat.cpp (C2664 char8_t/const char*, C2088/C2280 stringstream operator<< at lines 180/185/234/526/542/555/561; 15 errors). llama.cpp pinned to commit 8642541b255bfb5dc39cd351a178be09013a55d6 (sha256 1688A167...BBF2222D884953A4). Rebuilt with MSYS2 MinGW-w64 GCC 16.2.0 + Ninja (llama-chat.cpp compiles clean under GCC). Build 652 targets 0 errors. ctest 15/15 pass. Real-model smoke (qwen2 GGUF via gguf_inference.cpp+ggml_stage.cpp): 61 passed 0 failed. infer_cli: correct output, sha256/truncation/directory/backend rejections correct.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Clean MinGW build: 652 targets, 0 errors. ctest 15/15 pass (115.96s). Real-model smoke: 61 passed 0 failed. infer_cli: deterministic correct output, all rejection paths correct.

passed 61, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `52a2fe413` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-16_004415Z_cpp-distributed_52a2fe4`
