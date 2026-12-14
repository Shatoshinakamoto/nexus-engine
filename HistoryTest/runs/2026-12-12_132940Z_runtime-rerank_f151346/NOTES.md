# Notes for 2026-12-12_132940Z_runtime-rerank_f151346

## 2026-12-12 13:30 UTC

Model: Alibaba-NLP/gte-reranker-modernbert-base (Apache-2.0) converted with upstream llama.cpp convert_hf_to_gguf.py at e3473aa, --outtype f32; sha256 d987dadc14e7c5cd93e0601fd4488b63736aa373c54e468ed99d207dec55845a. Reference: transformers 5.27.1 + torch 2.15.0 CPU, float64, built-in ModernBertForSequenceClassification (mean pooling head). The 9th pair is 193 tokens, so the 128-token sliding window of the local layers is exercised. Result: max |logit diff| 6e-6.
