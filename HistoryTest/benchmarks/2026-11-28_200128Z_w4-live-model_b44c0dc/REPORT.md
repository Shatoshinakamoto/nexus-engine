# 2026-11-28_200128Z_w4-live-model_b44c0dc - live-model-validation with real Ollama and SmolLM2 135M

- **Category:** token-speed
- **Date (UTC):** 2026-11-28T20:01:28Z
- **Machine:** cloud container
- **Commit / branch:** b44c0dcd31ee0b91ee79e686827eef15a2c9e3be / claude/w4-ollama
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-11-28_200128Z_w4-live-model_b44c0dc](../../runs/2026-11-28_200128Z_w4-live-model_b44c0dc/RUN.md)
- **Entry made:** 2026-12-02T06:29:40Z by `scripts/bench_archive.py backfill`

## Summary in plain words

39 checks, 11 passed, 28 failed. Failures are mostly strict-answer checks the 135M model cannot meet: Ollama direct itself fails 5 of 6 questions, so those failures are not caused by the engine. The converted runtime answered identically to Ollama on chat and HTTP in the comparison file (matches_direct_response true for converted_runtime chat and HTTP). Pass: Ollama daemon, proxy start and /api/tags, compile, converted model exact marker via chat, HTTP and streaming, server start. Real faults seen: (1) 5 raw-prompt native CLI checks failed with 'did not report a positive integer generated_tokens' (exact marker returned 0000000000000000), (2) the proxy's answer for the logical-reasoning question echoed '[SYSTEM_INSTRUCTIONS] You are operating inside the NEX...' (prompt text leaked into a small model's reply).

passed 11, failed 28, skipped 0.

## What was measured and why

scripts/live-model-validation.py: Ollama direct, proxy in front of Ollama, compile of the Ollama model to .nexus q8_0 (the policy flag used, see how), native runtime raw, chat and HTTP.

## Setup

ollama serve with OLLAMA_MODELS in a scratch folder; ollama pull smollm2:135m; python3 scripts/live-model-validation.py --model smollm2:135m --models-dir <store> --policy q8_0 --output-dir <dir> --timeout 600 --max-tokens 16. The converted-model file and state database are left out of the archive (size).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **ollama:** 0.40.19 (GitHub release, extracted to a scratch folder, not installed)
- **model:** smollm2:135m (Ollama registry, F16)

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_sec | 4.25 |  | results/slim/converted-runtime-chat-code_string_result.json | result.tokens_per_sec |
| ttft_ms | 2937.4 |  | results/slim/converted-runtime-chat-code_string_result.json | result.ttft_ms |
| tokens_per_sec | 1.9 |  | results/slim/converted-runtime-chat-context_retrieval.json | result.tokens_per_sec |
| ttft_ms | 3297.6 |  | results/slim/converted-runtime-chat-context_retrieval.json | result.ttft_ms |
| tokens_per_sec | 3.72 |  | results/slim/converted-runtime-chat-exact_marker.json | result.tokens_per_sec |
| ttft_ms | 2826.3 |  | results/slim/converted-runtime-chat-exact_marker.json | result.ttft_ms |
| tokens_per_sec | 0.297 |  | results/slim/converted-runtime-chat-logical_reasoning.json | result.tokens_per_sec |
| ttft_ms | 3304.7 |  | results/slim/converted-runtime-chat-logical_reasoning.json | result.ttft_ms |
| tokens_per_sec | 3.78 |  | results/slim/converted-runtime-chat-python_code_reasoning.json | result.tokens_per_sec |
| ttft_ms | 3380.3 |  | results/slim/converted-runtime-chat-python_code_reasoning.json | result.ttft_ms |
| tokens_per_sec | 3.32 |  | results/slim/converted-runtime-chat-simple_arithmetic.json | result.tokens_per_sec |
| ttft_ms | 2414.7 |  | results/slim/converted-runtime-chat-simple_arithmetic.json | result.ttft_ms |
| tokens_per_sec | 0 |  | results/slim/converted-runtime-code_string_result.json | result.tokens_per_sec |
| ttft_ms | 1272.1 |  | results/slim/converted-runtime-code_string_result.json | result.ttft_ms |
| tokens_per_sec | 0 |  | results/slim/converted-runtime-context_retrieval.json | result.tokens_per_sec |
| ttft_ms | 1706.3 |  | results/slim/converted-runtime-context_retrieval.json | result.ttft_ms |
| tokens_per_sec | 8.18 |  | results/slim/converted-runtime-exact_marker.json | result.tokens_per_sec |
| ttft_ms | 1152.7 |  | results/slim/converted-runtime-exact_marker.json | result.ttft_ms |
| tokens_per_sec | 4.42 |  | results/slim/converted-runtime-http-code_string_result.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 2808.2 |  | results/slim/converted-runtime-http-code_string_result.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 2 |  | results/slim/converted-runtime-http-context_retrieval.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 3121.7 |  | results/slim/converted-runtime-http-context_retrieval.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 3.7 |  | results/slim/converted-runtime-http-exact_marker.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 2803.5 |  | results/slim/converted-runtime-http-exact_marker.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 0.318 |  | results/slim/converted-runtime-http-logical_reasoning.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 3096.5 |  | results/slim/converted-runtime-http-logical_reasoning.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 3.71 |  | results/slim/converted-runtime-http-python_code_reasoning.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 3457.9 |  | results/slim/converted-runtime-http-python_code_reasoning.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 3.42 |  | results/slim/converted-runtime-http-simple_arithmetic.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 2396.6 |  | results/slim/converted-runtime-http-simple_arithmetic.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 6.07 |  | results/slim/converted-runtime-logical_reasoning.json | result.tokens_per_sec |
| ttft_ms | 1812.5 |  | results/slim/converted-runtime-logical_reasoning.json | result.ttft_ms |
| tokens_per_sec | 0 |  | results/slim/converted-runtime-python_code_reasoning.json | result.tokens_per_sec |
| ttft_ms | 1703.6 |  | results/slim/converted-runtime-python_code_reasoning.json | result.ttft_ms |
| tokens_per_sec | 0 |  | results/slim/converted-runtime-simple_arithmetic.json | result.tokens_per_sec |
| ttft_ms | 1030.6 |  | results/slim/converted-runtime-simple_arithmetic.json | result.ttft_ms |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

Mixed: model too small for the strict checks (not a product fault); raw-prompt native CLI output and the proxy prompt echo are product findings, see docs/qa/real-run/w4-middleware.md.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 400 | `282887bcb959e5f8` |
| `run/RUN.md` | 6465 | `381f87b1e8de4b0b` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 224 | `c7a8ecb941aeb888` |
| `run/logs/run.log` | 63168 | `876429633d1cdfcf` |
| `run/results/slim/answer-comparison.json` | 18016 | `1ed21c39a8f9afaf` |
| `run/results/slim/chat-request-plan.json` | 2611 | `6ce0aee1411f7d31` |
| `run/results/slim/converted-runtime-chat-code_string_result.json` | 1682 | `03d5853d9580abeb` |
| `run/results/slim/converted-runtime-chat-context_retrieval.json` | 1624 | `301ca32fd59bc59a` |
| `run/results/slim/converted-runtime-chat-exact_marker.json` | 1525 | `b4709b7455102704` |
| `run/results/slim/converted-runtime-chat-logical_reasoning.json` | 1527 | `8f7b59fbb7dc63a1` |
| `run/results/slim/converted-runtime-chat-python_code_reasoning.json` | 1758 | `fd2d17e4e0b88218` |
| `run/results/slim/converted-runtime-chat-simple_arithmetic.json` | 1411 | `970bad63190c3274` |
| `run/results/slim/converted-runtime-code_string_result.json` | 1138 | `609388368a287701` |
| `run/results/slim/converted-runtime-context_retrieval.json` | 1226 | `e906f30c1ea82b66` |
| `run/results/slim/converted-runtime-exact_marker.json` | 1212 | `0c449885a069092b` |
| `run/results/slim/converted-runtime-http-code_string_result.json` | 913 | `7f8d480d17b1e640` |
| `run/results/slim/converted-runtime-http-context_retrieval.json` | 878 | `7ca47e0a5e70b9d5` |
| `run/results/slim/converted-runtime-http-exact_marker.json` | 828 | `0db7c93d5347c01b` |
| `run/results/slim/converted-runtime-http-logical_reasoning.json` | 835 | `577cecb11d606823` |
| `run/results/slim/converted-runtime-http-python_code_reasoning.json` | 883 | `e90af6634d850bc6` |
| `run/results/slim/converted-runtime-http-simple_arithmetic.json` | 786 | `9e65c2e76130e436` |
| `run/results/slim/converted-runtime-http-stream.json` | 2529 | `d13224093ff0586a` |
| `run/results/slim/converted-runtime-logical_reasoning.json` | 1389 | `f7dfa1f0aeb05988` |
| `run/results/slim/converted-runtime-python_code_reasoning.json` | 1251 | `ca797837ff0a4c60` |
| `run/results/slim/converted-runtime-server.log` | 103 | `5fdd4e064ce244f9` |
| `run/results/slim/converted-runtime-simple_arithmetic.json` | 995 | `7c1f8908f7415c0c` |
| `run/results/slim/converted-runtime-tags.json` | 559 | `f2c674cbfdf2ac4d` |
| `run/results/slim/live-model-validation.json` | 36839 | `1c10843464d540f6` |
| `run/results/slim/middleware-code_string_result.json` | 801 | `802c44406fbfee0c` |
| `run/results/slim/middleware-context_retrieval.json` | 774 | `63cc6413b793a6ff` |
| `run/results/slim/middleware-exact_marker.json` | 722 | `3085e0fe927f72af` |
| `run/results/slim/middleware-logical_reasoning.json` | 781 | `c8a68e3c2e94466c` |
| `run/results/slim/middleware-proxy.log` | 96 | `2fb47361596555ef` |
| `run/results/slim/middleware-python_code_reasoning.json` | 773 | `360d5d7001777c90` |
| `run/results/slim/middleware-simple_arithmetic.json` | 684 | `9f9e39739c86591f` |
| `run/results/slim/middleware-streaming-exact-marker.json` | 3960 | `da0fe7e3b98cf71c` |
| `run/results/slim/nexus-model-compile.log` | 1450 | `334dded89bb246ae` |
| `run/results/slim/nexus-model-inspect.log` | 120331 | `222bb23d4ab5b9ed` |
| `run/results/slim/nexus-runtime-chat-code_string_result.log` | 1804 | `78080dba532a23d8` |
| `run/results/slim/nexus-runtime-chat-context_retrieval.log` | 1780 | `f060aaea47f27318` |
| `run/results/slim/nexus-runtime-chat-exact_marker.log` | 1642 | `18ef536a68ddd6f8` |
| `run/results/slim/nexus-runtime-chat-logical_reasoning.log` | 1696 | `3b2fe383ce435f52` |
| `run/results/slim/nexus-runtime-chat-python_code_reasoning.log` | 1889 | `e01c0c323ced4b2c` |
| `run/results/slim/nexus-runtime-chat-simple_arithmetic.log` | 1525 | `c8f120407a9c6145` |
| `run/results/slim/nexus-runtime-code_string_result.log` | 1167 | `73a97d7e50111bc3` |
| `run/results/slim/nexus-runtime-context_retrieval.log` | 1271 | `a8e25af9b4d1df73` |
| `run/results/slim/nexus-runtime-exact_marker.log` | 1254 | `a34be7434da3344d` |
| `run/results/slim/nexus-runtime-logical_reasoning.log` | 1461 | `fbba49bbc8873ba2` |
| `run/results/slim/nexus-runtime-python_code_reasoning.log` | 1289 | `074dc8a5f12c0d57` |
| `run/results/slim/nexus-runtime-simple_arithmetic.log` | 1003 | `6d94015f59357bb6` |
| `run/results/slim/ollama-api-show.json` | 27189 | `2114fc5ee6e1395d` |
| `run/results/slim/ollama-direct-code_string_result.json` | 794 | `d646be23cbb76857` |
| `run/results/slim/ollama-direct-context_retrieval.json` | 770 | `e725aa793b3e2ba7` |
| `run/results/slim/ollama-direct-exact_marker.json` | 718 | `3cce27b2acb33512` |
| `run/results/slim/ollama-direct-logical_reasoning.json` | 720 | `3c9ddc55811600fa` |
| `run/results/slim/ollama-direct-python_code_reasoning.json` | 776 | `dd910567decf2327` |
| `run/results/slim/ollama-direct-simple_arithmetic.json` | 679 | `f52afcb6449a1797` |
| `run/results/slim/ollama-model-inspection.json` | 120090 | `810adad800f5a642` |
| `run/results/summary.txt` | 357 | `ccb6060dd0ff9b59` |

## How to reproduce

see how

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_200128Z_w4-live-model_b44c0dc`
