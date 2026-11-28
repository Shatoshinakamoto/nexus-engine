# 2026-11-28_200128Z_w4-live-model_b44c0dc — live-model-validation with real Ollama and SmolLM2 135M

- **Date (UTC) / duration:** 2026-11-28T20:01:28Z / not recorded
- **Requested by / task or thread:** real-run W4
- **Commit / branch / PR:** b44c0dcd31ee0b91ee79e686827eef15a2c9e3be / claude/w4-ollama
- **Area / components under test:** w4-live-model (eval test)
- **Machine:** cloud container

## What was tested and why

scripts/live-model-validation.py: Ollama direct, proxy in front of Ollama, compile of the Ollama model to .nexus q8_0 (the policy flag used, see how), native runtime raw, chat and HTTP.

## How it was run

ollama serve with OLLAMA_MODELS in a scratch folder; ollama pull smollm2:135m; python3 scripts/live-model-validation.py --model smollm2:135m --models-dir <store> --policy q8_0 --output-dir <dir> --timeout 600 --max-tokens 16. The converted-model file and state database are left out of the archive (size).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

39 checks, 11 passed, 28 failed. Failures are mostly strict-answer checks the 135M model cannot meet: Ollama direct itself fails 5 of 6 questions, so those failures are not caused by the engine. The converted runtime answered identically to Ollama on chat and HTTP in the comparison file (matches_direct_response true for converted_runtime chat and HTTP). Pass: Ollama daemon, proxy start and /api/tags, compile, converted model exact marker via chat, HTTP and streaming, server start. Real faults seen: (1) 5 raw-prompt native CLI checks failed with 'did not report a positive integer generated_tokens' (exact marker returned 0000000000000000), (2) the proxy's answer for the logical-reasoning question echoed '[SYSTEM_INSTRUCTIONS] You are operating inside the NEX...' (prompt text leaked into a small model's reply).

passed 11, failed 28, skipped 0.

## Failures and analysis

Mixed: model too small for the strict checks (not a product fault); raw-prompt native CLI output and the proxy prompt echo are product findings, see docs/qa/real-run/w4-middleware.md.

## Verdict: partial

Run completed with real Ollama; verdict partial because failures mix model weakness and two product faults.

## How to reproduce

see how

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/slim/answer-comparison.json`: result file
- `results/slim/chat-request-plan.json`: result file
- `results/slim/converted-runtime-chat-code_string_result.json`: result file
- `results/slim/converted-runtime-chat-context_retrieval.json`: result file
- `results/slim/converted-runtime-chat-exact_marker.json`: result file
- `results/slim/converted-runtime-chat-logical_reasoning.json`: result file
- `results/slim/converted-runtime-chat-python_code_reasoning.json`: result file
- `results/slim/converted-runtime-chat-simple_arithmetic.json`: result file
- `results/slim/converted-runtime-code_string_result.json`: result file
- `results/slim/converted-runtime-context_retrieval.json`: result file
- `results/slim/converted-runtime-exact_marker.json`: result file
- `results/slim/converted-runtime-http-code_string_result.json`: result file
- `results/slim/converted-runtime-http-context_retrieval.json`: result file
- `results/slim/converted-runtime-http-exact_marker.json`: result file
- `results/slim/converted-runtime-http-logical_reasoning.json`: result file
- `results/slim/converted-runtime-http-python_code_reasoning.json`: result file
- `results/slim/converted-runtime-http-simple_arithmetic.json`: result file
- `results/slim/converted-runtime-http-stream.json`: result file
- `results/slim/converted-runtime-logical_reasoning.json`: result file
- `results/slim/converted-runtime-python_code_reasoning.json`: result file
- `results/slim/converted-runtime-server.log`: result file
- `results/slim/converted-runtime-simple_arithmetic.json`: result file
- `results/slim/converted-runtime-tags.json`: result file
- `results/slim/live-model-validation.json`: result file
- `results/slim/middleware-code_string_result.json`: result file
- `results/slim/middleware-context_retrieval.json`: result file
- `results/slim/middleware-exact_marker.json`: result file
- `results/slim/middleware-logical_reasoning.json`: result file
- `results/slim/middleware-proxy.log`: result file
- `results/slim/middleware-python_code_reasoning.json`: result file
- `results/slim/middleware-simple_arithmetic.json`: result file
- `results/slim/middleware-streaming-exact-marker.json`: result file
- `results/slim/nexus-model-compile.log`: result file
- `results/slim/nexus-model-inspect.log`: result file
- `results/slim/nexus-runtime-chat-code_string_result.log`: result file
- `results/slim/nexus-runtime-chat-context_retrieval.log`: result file
- `results/slim/nexus-runtime-chat-exact_marker.log`: result file
- `results/slim/nexus-runtime-chat-logical_reasoning.log`: result file
- `results/slim/nexus-runtime-chat-python_code_reasoning.log`: result file
- `results/slim/nexus-runtime-chat-simple_arithmetic.log`: result file
- `results/slim/nexus-runtime-code_string_result.log`: result file
- `results/slim/nexus-runtime-context_retrieval.log`: result file
- `results/slim/nexus-runtime-exact_marker.log`: result file
- `results/slim/nexus-runtime-logical_reasoning.log`: result file
- `results/slim/nexus-runtime-python_code_reasoning.log`: result file
- `results/slim/nexus-runtime-simple_arithmetic.log`: result file
- `results/slim/ollama-api-show.json`: result file
- `results/slim/ollama-direct-code_string_result.json`: result file
- `results/slim/ollama-direct-context_retrieval.json`: result file
- `results/slim/ollama-direct-exact_marker.json`: result file
- `results/slim/ollama-direct-logical_reasoning.json`: result file
- `results/slim/ollama-direct-python_code_reasoning.json`: result file
- `results/slim/ollama-direct-simple_arithmetic.json`: result file
- `results/slim/ollama-model-inspection.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_200128Z_w4-live-model_b44c0dc`
