# 2026-12-22_164636Z_runtime-bml_b1e524c — Q2_K files in place by default (BML-1), and a client's thinking budget through the 9router gateway (BML-11)

- **Date (UTC) / duration:** 2026-12-22T16:46:36Z / 2400.0 s
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** b1e524ccc9b647b08178c19842a20279080ccab0 / main
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

Two changes. (1) BML-1: a GGUF whose main type is Q2_K is now used in place when the CPU has AVX2, instead of being copied to Q8_0 at load; two switches go back or extend it. The PC check BML-PC-1 decided this for Q2_K; the long-prompt runs here decide what happens to IQ3_XS and check that Q2_K does not read long prompts more slowly. (2) BML-11: the 9router gateway hands a client's thinking budget to a NEXUS runtime in the header x-nexus-think-budget.

## How it was run

Unit and integration tests in debug builds; claude-ui type check and tests; clippy for the whole workspace with warnings as errors. Real files: Qwen2.5-Coder-1.5B-Instruct Q2_K and IQ3_XS (bartowski, Apache-2.0) with the release build of 51d4d3732, whose loader and kernel code is the same as in the commit named here: bml1_lowbit_native compares in place and Q8_0 copy with an F16 transcode; ab_script.py starts a fresh server for every run and asks for two prompts of 34 tokens and one of 1,236 tokens, 48 greedy tokens each, two rounds with the order reversed in the second, nothing else running. Gateway: a scripted Ollama and OpenAI server records header and reply limit; then Qwen3-0.6B Q8_0 behind the real gateway, as an Ollama-style and as an OpenAI-style provider (release build of the test).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Real files (release build). Q2_K: without a switch the server uses the file in place; 639 against 1,565 MiB of tensor data, load 0.1 against 14.4 s, decode 14.60 against 7.97 tok/s (1.83x), worst logit error against F16 2.83e-4 of the range against 5.92e-3 for the copy, top token equal in 13 of 13 positions, same greedy text. IQ3_XS: without a switch the server copies; in place 692 MiB, decode 6.87 against 9.13 tok/s (0.75x), logit error 1.24e-3 against 1.64e-2.
Long prompt (1,236 tokens, two rounds). Q2_K: read in 32.2 / 36.8 s in place against 33.1 / 36.3 s from the copy; decode over all prompts 9.1 to 13.1 against 8.0 to 9.1 tok/s (1.14x to 1.43x); peak memory 829 against 2,411 MiB. IQ3_XS: read in 46.4 / 43.6 s in place against 31.9 / 36.6 s (1.45x / 1.19x the time); decode 5.4 to 8.4 against 8.0 to 8.9 tok/s (0.65x to 0.97x); peak memory 882 against 2,464 MiB. The text was the same both ways for every prompt. Decision: Q2_K in place by default, IQ3_XS stays a copy unless switched on.
Tests: 2,307 Rust tests passed in the nexus-runtime, nexus-ollama, nexus-ternary-kernels, nexus-router9 and nexus-detect crates (some ran again on the merged tree and count twice), 664 claude-ui tests passed and 3 skipped, workspace clippy clean. The end-to-end tiers 1 and 2 were run for their document checks only (F20); most of their other tests need programs that were not built here.
Gateway with the real model (Qwen3-0.6B, release build, 106 s): with a budget of 24 tokens from a Claude-style client the thinking block is closed after 24 tokens and an answer of 485 characters follows, with the runtime as an Ollama-style and as an OpenAI-style provider; without a budget the reply of 160 tokens ends while the model is still thinking. The header alone caps /api/chat and /v1/chat/completions the same way.

passed 2974, failed 0, skipped 26; duration 2400.0 s.

## Failures and analysis

None in the final runs. A first run of the real-model gateway test in a debug build was stopped by hand after 14 minutes because it was too slow (its log is kept as mpx-real-http-debug-stopped.log); the same test was then run in a release build.

## Verdict: pass

All tests pass and the default changes only for files that win on speed, accuracy and memory on the PC.

## How to reproduce

cargo test -p nexus-ollama -p nexus-ternary-kernels -p nexus-router9 --locked; cargo test -p nexus-runtime --locked --lib --test bml1_default_q2k --test bml1_lowbit_matvec --test direct_load --test mpx_think; NEXUS_LOWBIT_MODEL=<Q2_K.gguf> cargo test --release -p nexus-runtime --test bml1_lowbit_native -- --nocapture; NEXUS_REAL_THINK_MODEL=<Qwen3-0.6B-Q8_0.gguf> cargo test --release -p nexus-runtime --test mpx_think thinking_cap_over_http -- --nocapture; python3 -I logs/ab_script.py.txt <nexus-runtime> <models dir> out.jsonl 2 <Q2_K model>:default <IQ3_XS model>:ones

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/ab.jsonl`: log of the run
- `logs/logs/ab.log`: log of the run
- `logs/logs/ab_script.py.txt`: log of the run
- `logs/logs/claude-ui-tests.log`: log of the run
- `logs/logs/claude-ui-types.log`: log of the run
- `logs/logs/clippy-workspace-merged.log`: log of the run
- `logs/logs/e2e-document-checks.txt`: log of the run
- `logs/logs/mpx-real-http-debug-stopped.log`: log of the run
- `logs/logs/mpx-real-http-release.log`: log of the run
- `logs/logs/real-IQ3_XS.log`: log of the run
- `logs/logs/real-Q2_K.log`: log of the run
- `logs/logs/tests-nexus-ollama-and-kernels.log`: log of the run
- `logs/logs/tests-router9-and-detect-merged.log`: log of the run
- `logs/logs/tests-runtime-integration.log`: log of the run
- `logs/logs/tests-runtime-merged.log`: log of the run
- `logs/logs/unit-nexus-runtime.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_164636Z_runtime-bml_b1e524c`
