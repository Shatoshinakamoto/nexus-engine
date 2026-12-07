# Notes for 2026-12-07_062920Z_runtime-spec_763d3c7

## 2026-12-07 06:39 UTC

Analysis: greedy tokens equal plain decoding in all 32 cases (required). Early exit (k=4) is still 0.19-0.22x of plain speed with 3-6 % acceptance on both models: it stays off and AR-10 auto-off remains right. Prompt lookup: SmolLM2 code_copy 1.09/1.26/1.25x (k=2/4/8, acceptance 85-97 %), doc_summary 1.03/1.11/1.23x. Qwen2.5 0.5B lookup ratios range 0.90-1.28x, but its story prompt proposed zero drafts and still read 1.18-1.28x, so single runs have about +-25 % noise on this VM; Qwen lookup results are inconclusive here. SmolLM2 story and facts end almost at once (0 decode tok/s in every mode) and carry no information. Follow-up run uses 3 repetitions and medians.
