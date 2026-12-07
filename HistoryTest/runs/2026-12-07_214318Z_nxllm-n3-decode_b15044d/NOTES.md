# Notes for 2026-12-07_214318Z_nxllm-n3-decode_b15044d

## 2026-12-07 21:44 UTC

Verdict: N3 gate NOT met. Same GGUF, 4 threads, 128 tokens: Q8_0 NEXUS 32.5 vs llama.cpp b13055 85.9 tok/s (0.38x); Q4_K_M 33.4 vs 58.2 (0.57x). NEXUS decode speed is the same for both files, consistent with K-quants being repacked to its Q8_0 path at load. llama-bench measures tg128 from an empty context; NEXUS decodes after a 17-token prompt, a small difference at this length.
