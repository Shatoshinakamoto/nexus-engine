# Notes for 2026-12-07_063944Z_runtime-spec_7ad7a61

## 2026-12-07 06:50 UTC

Analysis: greedy tokens equal plain decoding in all 24 cases. With 3 alternating repetitions the noise floor is about +-2 % (Qwen story proposes no drafts: 0.996-1.017x). Prompt lookup was never slower. SmolLM2 135M: code_copy 1.16/1.21/1.29x and doc_summary 1.13/1.36/1.31x for k=2/4/8 (acceptance 71-97 %). Qwen2.5 0.5B: facts 1.04-1.05x, code_copy 1.07-1.08x, doc_summary 1.05-1.06x (few drafts: the model paraphrases instead of copying). Versus the AR-10 probe on 2026-12-06 (F16 .nexus, before the transposed-hsum kernels: SmolLM2 code_copy 1.16x, doc_summary 1.07x) the gain on copy-heavy text grew to 1.29-1.36x, consistent with cheaper batched verification. Early exit (run 2026-12-07_062920Z) stays 0.19-0.22x. SmolLM2 story/facts end at once and carry no information.
