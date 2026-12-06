# 2026-11-28_201517Z_w4-live-model_53a11b1 - live-model-validation with a model big enough to answer (qwen2.5:1.5b)

- **Category:** token-speed
- **Date (UTC):** 2026-11-28T20:15:17Z
- **Machine:** cloud container
- **Commit / branch:** 53a11b1041bb1247604baacb2320a710c3816c4f / claude/w4-trace
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-11-28_201517Z_w4-live-model_53a11b1](../../runs/2026-11-28_201517Z_w4-live-model_53a11b1/RUN.md)
- **Entry made:** 2026-12-02T06:29:40Z by `scripts/bench_archive.py backfill`

## Summary in plain words

39 checks, 29 passed, 10 failed. Proxy, converted-runtime chat and converted-runtime HTTP matched Ollama's direct answer in 6 of 6 questions each. The 10 failures: logical_reasoning on 4 paths (every path including Ollama direct answers 'no'; the model is wrong, expected 'yes'), and 6 raw-prompt native CLI checks (untemplated prompt: the model answers and then keeps going past the marker, so the exact-answer check cannot pass). No proxy prompt echo at this size.

passed 29, failed 10, skipped 0.

## What was measured and why

Same script as the smollm2 run, with qwen2.5:1.5b, to separate model weakness from engine faults.

## Setup

ollama serve (scratch OLLAMA_MODELS); python3 scripts/live-model-validation.py --model qwen2.5:1.5b --models-dir <store> --policy q8_0 --output-dir <dir> --timeout 900 --max-tokens 24. Converted model and state database left out of the archive (size).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **ollama:** 0.40.19 (scratch folder)
- **model:** qwen2.5:1.5b (Ollama registry), compiled to .nexus q8_0

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| tokens_per_sec | 0.0315 |  | results/slim/converted-runtime-chat-code_string_result.json | result.tokens_per_sec |
| ttft_ms | 31126.9 |  | results/slim/converted-runtime-chat-code_string_result.json | result.ttft_ms |
| tokens_per_sec | 0.028 |  | results/slim/converted-runtime-chat-context_retrieval.json | result.tokens_per_sec |
| ttft_ms | 35055.4 |  | results/slim/converted-runtime-chat-context_retrieval.json | result.ttft_ms |
| tokens_per_sec | 0.302 |  | results/slim/converted-runtime-chat-exact_marker.json | result.tokens_per_sec |
| ttft_ms | 29510.3 |  | results/slim/converted-runtime-chat-exact_marker.json | result.ttft_ms |
| tokens_per_sec | 0.0269 |  | results/slim/converted-runtime-chat-logical_reasoning.json | result.tokens_per_sec |
| ttft_ms | 36535.5 |  | results/slim/converted-runtime-chat-logical_reasoning.json | result.ttft_ms |
| tokens_per_sec | 0.0526 |  | results/slim/converted-runtime-chat-python_code_reasoning.json | result.tokens_per_sec |
| ttft_ms | 36751.4 |  | results/slim/converted-runtime-chat-python_code_reasoning.json | result.ttft_ms |
| tokens_per_sec | 0.0687 |  | results/slim/converted-runtime-chat-simple_arithmetic.json | result.tokens_per_sec |
| ttft_ms | 27881.3 |  | results/slim/converted-runtime-chat-simple_arithmetic.json | result.ttft_ms |
| tokens_per_sec | 0.872 |  | results/slim/converted-runtime-code_string_result.json | result.tokens_per_sec |
| ttft_ms | 13322.9 |  | results/slim/converted-runtime-code_string_result.json | result.ttft_ms |
| tokens_per_sec | 0.776 |  | results/slim/converted-runtime-context_retrieval.json | result.tokens_per_sec |
| ttft_ms | 17246.2 |  | results/slim/converted-runtime-context_retrieval.json | result.ttft_ms |
| tokens_per_sec | 0.9 |  | results/slim/converted-runtime-exact_marker.json | result.tokens_per_sec |
| ttft_ms | 12363.0 |  | results/slim/converted-runtime-exact_marker.json | result.ttft_ms |
| tokens_per_sec | 0.0309 |  | results/slim/converted-runtime-http-code_string_result.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 31739.3 |  | results/slim/converted-runtime-http-code_string_result.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 0.0279 |  | results/slim/converted-runtime-http-context_retrieval.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 35245.5 |  | results/slim/converted-runtime-http-context_retrieval.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 0.295 |  | results/slim/converted-runtime-http-exact_marker.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 29663.9 |  | results/slim/converted-runtime-http-exact_marker.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 0.0267 |  | results/slim/converted-runtime-http-logical_reasoning.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 36838.5 |  | results/slim/converted-runtime-http-logical_reasoning.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 0.0529 |  | results/slim/converted-runtime-http-python_code_reasoning.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 36619.3 |  | results/slim/converted-runtime-http-python_code_reasoning.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 0.066 |  | results/slim/converted-runtime-http-simple_arithmetic.json | response.nexus_telemetry.tokens_per_sec |
| ttft_ms | 29042.8 |  | results/slim/converted-runtime-http-simple_arithmetic.json | response.nexus_telemetry.ttft_ms |
| tokens_per_sec | 0.743 |  | results/slim/converted-runtime-logical_reasoning.json | result.tokens_per_sec |
| ttft_ms | 18236.0 |  | results/slim/converted-runtime-logical_reasoning.json | result.ttft_ms |
| tokens_per_sec | 0.735 |  | results/slim/converted-runtime-python_code_reasoning.json | result.tokens_per_sec |
| ttft_ms | 18607.5 |  | results/slim/converted-runtime-python_code_reasoning.json | result.ttft_ms |
| tokens_per_sec | 1 |  | results/slim/converted-runtime-simple_arithmetic.json | result.tokens_per_sec |
| ttft_ms | 9806.5 |  | results/slim/converted-runtime-simple_arithmetic.json | result.ttft_ms |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

None attributable to engine code. logical_reasoning: model error, identical on all paths. Raw-prompt CLI: exact-answer check cannot pass without a chat template.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 5890 | `5e820401de6bc153` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 198 | `fae026558f2af24e` |
| `run/logs/run.log` | 63625 | `096226a8b62ada8d` |
| `run/results/slim/answer-comparison.json` | 17663 | `ea4149cc2d0b95d7` |
| `run/results/slim/chat-request-plan.json` | 2611 | `daeeb18266e15285` |
| `run/results/slim/converted-runtime-chat-code_string_result.json` | 1467 | `710c70a029260b06` |
| `run/results/slim/converted-runtime-chat-context_retrieval.json` | 1547 | `b7c336aeced8569b` |
| `run/results/slim/converted-runtime-chat-exact_marker.json` | 1499 | `abbcdb92dbe29c43` |
| `run/results/slim/converted-runtime-chat-logical_reasoning.json` | 1539 | `6c22b186c26ffdcc` |
| `run/results/slim/converted-runtime-chat-python_code_reasoning.json` | 1553 | `0499f1ca95320ec6` |
| `run/results/slim/converted-runtime-chat-simple_arithmetic.json` | 1328 | `d4c699fa1997ff6b` |
| `run/results/slim/converted-runtime-code_string_result.json` | 1422 | `5e7d017dfb483f11` |
| `run/results/slim/converted-runtime-context_retrieval.json` | 1563 | `38095b9b20d47634` |
| `run/results/slim/converted-runtime-exact_marker.json` | 1361 | `7a4dbb0519c442ef` |
| `run/results/slim/converted-runtime-http-code_string_result.json` | 846 | `fffeb66597caf5d4` |
| `run/results/slim/converted-runtime-http-context_retrieval.json` | 860 | `b0da2ba9dfd4984b` |
| `run/results/slim/converted-runtime-http-exact_marker.json` | 838 | `acff191a4658a1f8` |
| `run/results/slim/converted-runtime-http-logical_reasoning.json` | 846 | `4928431867f68cec` |
| `run/results/slim/converted-runtime-http-python_code_reasoning.json` | 845 | `06f7900a9504f390` |
| `run/results/slim/converted-runtime-http-simple_arithmetic.json` | 787 | `a5d6073ab60f1532` |
| `run/results/slim/converted-runtime-http-stream.json` | 2235 | `a00a513eb4b59c72` |
| `run/results/slim/converted-runtime-logical_reasoning.json` | 1564 | `02252d456054657a` |
| `run/results/slim/converted-runtime-python_code_reasoning.json` | 1551 | `4455dceb58425d22` |
| `run/results/slim/converted-runtime-server.log` | 104 | `75bf0d9f790e3e52` |
| `run/results/slim/converted-runtime-simple_arithmetic.json` | 1307 | `60a5b696ed13dbb3` |
| `run/results/slim/converted-runtime-tags.json` | 560 | `38bf239a446dac2c` |
| `run/results/slim/live-model-validation.json` | 36072 | `85f9028162946312` |
| `run/results/slim/middleware-code_string_result.json` | 736 | `2a6f7595ea4b4444` |
| `run/results/slim/middleware-context_retrieval.json` | 750 | `a334665e90c65758` |
| `run/results/slim/middleware-exact_marker.json` | 718 | `667ef17d5fbaa7f5` |
| `run/results/slim/middleware-logical_reasoning.json` | 724 | `e05be9b2c7b56961` |
| `run/results/slim/middleware-proxy.log` | 96 | `1a6ee4b504d87f86` |
| `run/results/slim/middleware-python_code_reasoning.json` | 736 | `481bb131eca44bd7` |
| `run/results/slim/middleware-simple_arithmetic.json` | 673 | `397b2d567fe96516` |
| `run/results/slim/middleware-streaming-exact-marker.json` | 2963 | `7923ce20b3d20b2f` |
| `run/results/slim/nexus-model-compile.log` | 1461 | `db8649bc224be616` |
| `run/results/slim/nexus-model-inspect.log` | 144996 | `89e3b66fc65007b9` |
| `run/results/slim/nexus-runtime-chat-code_string_result.log` | 1645 | `6bfa72e85977d71d` |
| `run/results/slim/nexus-runtime-chat-context_retrieval.log` | 1740 | `b094b952496005e2` |
| `run/results/slim/nexus-runtime-chat-exact_marker.log` | 1639 | `a0a3bfa51cb0cee1` |
| `run/results/slim/nexus-runtime-chat-logical_reasoning.log` | 1731 | `b1f117ebd9642cec` |
| `run/results/slim/nexus-runtime-chat-python_code_reasoning.log` | 1735 | `bc1083b48bd22c78` |
| `run/results/slim/nexus-runtime-chat-simple_arithmetic.log` | 1482 | `8ccaa4ecb9d5b909` |
| `run/results/slim/nexus-runtime-code_string_result.log` | 1464 | `d6fa415fdcb7be9f` |
| `run/results/slim/nexus-runtime-context_retrieval.log` | 1620 | `37515d150d52dfd7` |
| `run/results/slim/nexus-runtime-exact_marker.log` | 1385 | `22cf157579418eda` |
| `run/results/slim/nexus-runtime-logical_reasoning.log` | 1622 | `7acc2aaed8fb9a4e` |
| `run/results/slim/nexus-runtime-python_code_reasoning.log` | 1599 | `be8be8f6e5e8576f` |
| `run/results/slim/nexus-runtime-simple_arithmetic.log` | 1327 | `8f03885d843d6d7b` |
| `run/results/slim/ollama-api-show.json` | 28787 | `8d660684f519e73e` |
| `run/results/slim/ollama-direct-code_string_result.json` | 734 | `58738dcbc79e0da3` |
| `run/results/slim/ollama-direct-context_retrieval.json` | 747 | `efab071c05e93299` |
| `run/results/slim/ollama-direct-exact_marker.json` | 719 | `4be480421975df7f` |
| `run/results/slim/ollama-direct-logical_reasoning.json` | 723 | `8a77c0b58220ec41` |
| `run/results/slim/ollama-direct-python_code_reasoning.json` | 735 | `d8ef7acf586cfbe9` |
| `run/results/slim/ollama-direct-simple_arithmetic.json` | 668 | `48ef709d64d461e0` |
| `run/results/slim/ollama-model-inspection.json` | 144755 | `de3ea08acf62bc99` |
| `run/results/summary.txt` | 357 | `f3663bd308d66b5a` |

## How to reproduce

see how

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_201517Z_w4-live-model_53a11b1`
