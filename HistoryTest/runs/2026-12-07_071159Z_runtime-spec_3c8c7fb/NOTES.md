# Notes for 2026-12-07_071159Z_runtime-spec_3c8c7fb

## 2026-12-07 07:22 UTC

Analysis: tokens identical in all 24 cases. After the no-lock-in fix adaptive matches or beats the best fixed draft length where drafting pays: SmolLM2 code_copy 1.36x (k4 1.19, k8 1.23), doc_summary 1.28x (k4 1.18, k8 1.30), with 97-98 % of drafts accepted (fixed k8: 71-85 %), so far less wasted verification. On Qwen2.5 0.5B, where few drafts are proposed, all lookup settings sit in 0.91-1.13x; this run's spread (story with zero drafts 0.98-1.02, code_copy 0.91-0.97 with 2-8 drafts) shows about +-7 % noise, so Qwen differences are not significant. Verdict: adaptive removes the need to tune k; stays opt-in until the PC pass.
