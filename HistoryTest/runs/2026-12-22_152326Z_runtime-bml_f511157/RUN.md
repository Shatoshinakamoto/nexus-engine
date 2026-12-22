# 2026-12-22_152326Z_runtime-bml_f511157 — BML-11: thinking cap on Anthropic requests, and keep-alives that reach dialect clients

- **Date (UTC) / duration:** 2026-12-22T15:23:26Z / not recorded
- **Requested by / task or thread:** BML-11 thinking cap
- **Commit / branch / PR:** f5111579c2aaa037006c0ec4eb8b77eb60fa37b6 / main
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

(1) /v1/messages and /v1/responses streams must send something at least every 15 s while the model is busy; before this change they never did. (2) thinking.budget_tokens of a /v1/messages request caps the thinking of a model that has a thinking block, and changes nothing for other models. (3) The merged tree still builds, lints and passes the touched tests.

## How it was run

Unit tests with a stand-in stream; synthetic model over HTTP; Qwen3-0.6B-Q8_0 over HTTP on four routes, each buffered and streamed; and a timing client on loopback that notes when each piece of a stream arrives while a long prompt is read, with the release binary before the fix (tree d2c57206c) and after it (tree 717839c0b). Prompts name their route, so no request reuses the prefix of another. fix_*, release_* and keepalive_* logs are from tree 717839c0b, merged_tree_1 from df9981458, merged_tree_2 and python from f5111579c. Nothing else ran during the timing.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Keep-alives, with a prompt of 70 log lines: before the fix the longest silence was 23.9 s on /v1/messages and 24.4 s on /v1/responses, with no keep-alive; after it 15.0 s on both, with one keep-alive at 15.0 s. /v1/chat/completions was right before and after (15.0 s). With 210 log lines, on /v1/messages: 119.1 s of silence before the fix; after it seven keep-alives, 15 s apart, longest silence 15.0 s, first text at the same time (119.2 s). With the old timer put back the new unit test fails with 0 keep-alives (fix_mutation_must_fail.log); that failure is expected. Real model: nexus_think is {tokens 24, capped 1} for a cap of 24 on /v1/chat/completions and /api/chat, buffered and streamed; /api/generate reports 0 and 0, because a raw prompt opens no thinking block; /v1/messages with budget_tokens 24 closes the block at 24 and answers (485 characters), buffered and streamed, while the same request without a budget is still thinking when its 160 tokens are used up. Whole-workspace clippy with -D warnings, formatting and the lock file check pass on both merged trees.

passed 93, failed 0, skipped 3.

## Failures and analysis

None. Three tests of mpx_think need a real model and return early in the debug run (counted as skipped); one of them ran in release_real_model_http.log, the other two passed on tree d2c57206c (see the record of the earlier runs), and the text engine, the tokenizer and the kernels (engine.rs, serving.rs, tokenizer.rs, sampler.rs, nexus-ollama, nexus-ternary-kernels) did not change after that. Not covered: a real Cloudflare tunnel, and requests through nexus-router9, which does not pass the budget on.

## Verdict: pass

Every check of the change passes, and the fault was reproduced before the fix and is gone after it.

## How to reproduce

cargo test -p nexus-runtime --lib -- bml11 nti100 dialect; cargo test -p nexus-runtime --test mpx_think; NEXUS_REAL_THINK_MODEL=<Qwen3-0.6B-Q8_0.gguf> cargo test --release -p nexus-runtime --test mpx_think -- --nocapture thinking_cap_over_http_on_a_real_reasoning_model; keepalive_measure.sh <binary> <port> 70, and with ROUTES=/v1/messages and 210

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/final/fix_integration.log`: log of the run
- `logs/final/fix_lib_tests.log`: log of the run
- `logs/final/fix_mpx_think_debug.log`: log of the run
- `logs/final/fix_mutation.diff`: log of the run
- `logs/final/fix_mutation_must_fail.log`: log of the run
- `logs/final/keepalive_measure.sh`: log of the run
- `logs/final/keepalive_messages_route_210_lines.log`: log of the run
- `logs/final/keepalive_sse_timing.py`: log of the run
- `logs/final/keepalive_three_routes_70_lines.log`: log of the run
- `logs/final/merged_tree_1_clippy.log`: log of the run
- `logs/final/merged_tree_1_fmt.log`: log of the run
- `logs/final/merged_tree_1_integration.log`: log of the run
- `logs/final/merged_tree_1_lib_tests.log`: log of the run
- `logs/final/merged_tree_1_lock.log`: log of the run
- `logs/final/merged_tree_1_mpx_think_debug.log`: log of the run
- `logs/final/merged_tree_2_clippy.log`: log of the run
- `logs/final/merged_tree_2_fmt.log`: log of the run
- `logs/final/merged_tree_2_integration.log`: log of the run
- `logs/final/merged_tree_2_lib_tests.log`: log of the run
- `logs/final/merged_tree_2_lock.log`: log of the run
- `logs/final/proxy_unit_tree_d2c57206c.log`: log of the run
- `logs/final/python_coverage_audit.log`: log of the run
- `logs/final/python_docs_tests.log`: log of the run
- `logs/final/python_lcb_tests.log`: log of the run
- `logs/final/python_line_ending_tests.log`: log of the run
- `logs/final/python_needle_check_tests.log`: log of the run
- `logs/final/python_roadmap_check.log`: log of the run
- `logs/final/python_roadmap_inventory.log`: log of the run
- `logs/final/release_build.log`: log of the run
- `logs/final/release_real_model_http.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_152326Z_runtime-bml_f511157`
