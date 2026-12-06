# Notes for 2026-12-06_102504Z_runtime-q4h_528e17f

## 2026-12-06 10:32 UTC

Verdict for the idea: engine benchmark did not confirm lab L6. Weight MSE with GGML Q4_0 drops ~10% (numpy check on 28 Qwen projections), but engine perplexity rose 1.6% (Qwen) and 1.9% (SmolLM2) with mixed per-text signs. The lab's baseline quantizer (absmax/7) was weaker than GGML Q4_0 (max/-8, 22% lower weight error). Q4_0H code reverted per the owner rule (build only what benchmarks well).
