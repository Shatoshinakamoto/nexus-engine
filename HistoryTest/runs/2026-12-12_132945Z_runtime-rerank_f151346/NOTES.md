# Notes for 2026-12-12_132945Z_runtime-rerank_f151346

## 2026-12-12 13:30 UTC

Model: gpustack/jina-reranker-v1-tiny-en-GGUF FP16 (Apache-2.0), sha256 ad9f450c1053a431e2e3746d1f9f7768fb9183cf0796e046983a3449dca093c2. Upstream llama.cpp at e3473aa cannot convert this checkpoint (unknown pre-tokenizer), and both converters drop bert.pooler.dense, which Hugging Face JinaBertForSequenceClassification uses; such a GGUF computes tanh(classifier(h0)). Reference jina_ref.py is an independent NumPy float64 implementation from the HF safetensors + tokenizer.json (no remote code run) and writes both graphs: NEXUS matches the GGUF graph (logits_no_pooler) to 1e-6 with identical ids; that graph orders all 36 pair-of-pairs the same way as the full HF graph (with pooler), but raw scores differ, so scores from this GGUF are not the published model's scores.
