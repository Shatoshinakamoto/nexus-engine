# Notes for 2026-11-30_110040Z_runtime-deepseek_a615fe6

## 2026-11-30 11:03 UTC

Analysis: both failures are the test's token limit, not wrong answers. The arithmetic answer was cut at 40 tokens while the model was still writing out its steps, and the code-reading answer was cut while quoting the code; neither contradicts the expected result. This run also used the GPT-2 default pre-tokenizer (the DeepSeek pre-tokenizer was added after it started), and set -e stopped the script before the cargo exactness tests ran. Follow-up: the test now allows 160 tokens for those two questions and the pre-tokenizer matches the Hugging Face ids; see the next runtime-deepseek run.
