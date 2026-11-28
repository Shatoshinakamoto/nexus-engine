# 2026-11-28_201517Z_w4-live-model_53a11b1 — live-model-validation with a model big enough to answer (qwen2.5:1.5b)

- **Date (UTC) / duration:** 2026-11-28T20:15:17Z / not recorded
- **Requested by / task or thread:** real-run W4
- **Commit / branch / PR:** 53a11b1041bb1247604baacb2320a710c3816c4f / claude/w4-trace
- **Area / components under test:** w4-live-model (eval test)
- **Machine:** cloud container

## What was tested and why

Same script as the smollm2 run, with qwen2.5:1.5b, to separate model weakness from engine faults.

## How it was run

ollama serve (scratch OLLAMA_MODELS); python3 scripts/live-model-validation.py --model qwen2.5:1.5b --models-dir <store> --policy q8_0 --output-dir <dir> --timeout 900 --max-tokens 24. Converted model and state database left out of the archive (size).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

39 checks, 29 passed, 10 failed. Proxy, converted-runtime chat and converted-runtime HTTP matched Ollama's direct answer in 6 of 6 questions each. The 10 failures: logical_reasoning on 4 paths (every path including Ollama direct answers 'no'; the model is wrong, expected 'yes'), and 6 raw-prompt native CLI checks (untemplated prompt: the model answers and then keeps going past the marker, so the exact-answer check cannot pass). No proxy prompt echo at this size.

passed 29, failed 10, skipped 0.

## Failures and analysis

None attributable to engine code. logical_reasoning: model error, identical on all paths. Raw-prompt CLI: exact-answer check cannot pass without a chat template.

## Verdict: partial

Engine paths agree with Ollama; the failures are the model and a check that cannot pass on raw completions.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_201517Z_w4-live-model_53a11b1`
