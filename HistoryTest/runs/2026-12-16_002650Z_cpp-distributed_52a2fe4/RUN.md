# 2026-12-16_002650Z_cpp-distributed_52a2fe4 — cpp-distributed

- **Date (UTC) / duration:** 2026-12-16T00:26:50Z / not recorded
- **Requested by / task or thread:** PRC-E-12 (llama.cpp-gated verified_model)
- **Commit / branch / PR:** 52a2fe413 / not recorded
- **Area / components under test:** cpp-distributed (build test)
- **Machine:** cloud container

## What was tested and why

Compile and run the llama.cpp-gated parts of verified_model (gguf_inference.cpp, ggml_stage.cpp, llama_adapter.cpp, gguf.cpp) with llama.cpp enabled, closing PRC-E-12 (PRC-D-06 follow-up)

## How it was run

MSVC/VS18 failed on llama-chat.cpp (C2664 char8_t/const char*, C2088/C2280 stringstream operator<< at lines 180/185/234/526/542/555/561; 15 errors). llama.cpp source pinned to commit 8642541b255bfb5dc39cd351a178be09013a55d6 (sha256 1688A167A8EDD9499CDD0C19B8BD044F0FA184B466981977BBF2222D884953A4, verified against P2PGPU_LLAMA_SHA256). Rebuilt with MSYS2 MinGW-w64 GCC 16.2.0 + Ninja: cmake -S P2P-AI-Distributed/CPP -B /tmp/b-p2pgpu-mingw -G Ninja -DP2PGPU_WITH_LLAMA=ON -DP2PGPU_LLAMA_SOURCE_DIR=/tmp/llama-commit -DP2PGPU_FETCH_DEPS=ON -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++ -DCMAKE_C_COMPILER=gcc. llama-chat.cpp compiles clean under GCC. Build: 652 targets, 0 errors. Full ctest: 15/15 pass (115.96s). Real-model smoke: test_inference.exe with P2PGPU_TEST_MODEL=/tmp/tiny-test.gguf (Qwen2.5-0.5B-Instruct q4_0, 428 MB, sha256 7671c0c3...18edaf6ed) + P2PGPU_TEST_MODEL_SHA256: SMOKE backend=cpu device=cpu arch=qwen2 prompt_tokens=5 generated=16, 61 passed 0 failed. infer_cli.exe: 'What is 2+2?' -> 'The answer is 4'; wrong sha256 rejected (ChecksumMismatch, exit 1); truncated model rejected (PayloadTooLarge, exit 1); directory path rejected (InvalidArgument, exit 1); backend='bogus' rejected (exit 2).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Clean MinGW build: 652 targets, 0 errors. ctest 15/15 pass (115.96s). Real-model smoke (gguf_inference.cpp + ggml_stage.cpp, llama.cpp v0.8.0, CPU, qwen2): 61 passed 0 failed. infer_cli real-model: deterministic correct output for multiple prompts, sha256-verified, all rejection paths correct.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-16_002650Z_cpp-distributed_52a2fe4`
