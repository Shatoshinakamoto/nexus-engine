# Notes for 2026-11-30_225738Z_runtime_1189249

## 2026-11-30 22:58 UTC

Tally read from logs/output.log: 9 of 9 chat answers correct (Paris, 144, Jupiter for each of Qwen 2.5 0.5B Q4_K_M via ollama:, Q8_0 via ollama:, SmolLM2-135M BF16 safetensors folder). Load mode per the runtime's own line: Q4_K_M 134 of 290 tensors in place, 361 MiB transcoded; Q8_0 290 of 290 in place, 0 MiB; SmolLM2 0 of 272 in place, 136 MiB (BF16). Plain Q8_0 GGUF file gives the same greedy continuation as the same file converted to .nexus (q8_0). Server: /api/tags listed 3 direct models; /api/chat answered Tokyo for both names; traversal name refused 400; unknown settings key refused 422; setting off lists 0 models. Wall times include model load (about 3.5 s transcode for Q4_K_M, under 0.5 s zero-copy).
