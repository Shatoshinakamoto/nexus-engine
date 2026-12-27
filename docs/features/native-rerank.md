# Native rerank: cross-encoder rerankers, Jina v2 and ModernBERT encoders (PRC-14, NRT-2)

## 1. Overview

A reranker (cross-encoder) reads a query and one document together and returns a relevance score. It is more
accurate than comparing two separate embeddings, so retrieval pipelines use it to reorder the top results.

Before 2026-12-12, `/v1/rerank` only compared embeddings (bi-encoder cosine) and refused reranker GGUFs at load,
because their `cls.*` head was not part of the encoder graph. Now NEXUS runs reranker GGUFs natively, in-process,
with no Ollama or llama.cpp at run time:

| Family (`general.architecture`) | Example model (licence) | What is new |
|---|---|---|
| `bert` + head | `cross-encoder/ms-marco-MiniLM-L6-v2` (Apache-2.0) | classification head, token type 1 on the document |
| `modern-bert` | `Alibaba-NLP/gte-reranker-modernbert-base` (Apache-2.0) | whole family: pre-LayerNorm, alternating 128-token sliding-window and global RoPE attention, GeGLU, mean-pooled head with its own LayerNorm, ModernBERT byte-level BPE tokenizer |
| `bert` + head, XLM-RoBERTa tokenizer | `BAAI/bge-reranker-v2-m3` (Apache-2.0) | since 2026-12-26: SentencePiece unigram tokenizer, `</s></s>` pair |
| `qwen3` with pooling type 4 | `Qwen/Qwen3-Reranker-0.6B` (Apache-2.0) | since 2026-12-26: a decoder that answers "yes" or "no" (section 2) |
| `jina-bert-v2` | `jinaai/jina-reranker-v1-tiny-en` (Apache-2.0) | whole family: ALiBi with the Hugging Face slope rule, GeGLU, Jina v1 English BPE tokenizer, RoBERTa-style `</s></s>` pair |

## 2. How it works

```mermaid
flowchart LR
  Q[query] --> T[tokenizer]
  D[document] --> T
  T -->|"BOS q SEP [SEP] d EOS + token types"| E[encoder_bert.rs forward_typed]
  E --> P{pool}
  P -->|cls: token 0| H[cls -> act -> cls.norm -> cls.output]
  P -->|mean: ModernBERT| H
  H --> S[raw logit = relevance_score]
```

- **Load** (`crates/nexus-ollama/src/encoder.rs`): `rank_head_from_gguf` reads the head (`cls.weight`, optional
  `cls.bias`, `cls.norm.*`, `cls.output.*`), the activation `<arch>.classifier.activation` (default `tanh`, as
  llama.cpp) and the pooling `<arch>.classifier.pooling_type` (default CLS). The manifest's embedding pooling becomes
  `"rank"`. Every tensor is still matched by name and shape.
- **Pair input** (`NexusEngine::rerank_pair`, `engine.rs`): `BOS query SEP document EOS`; Jina (RoBERTa tokenizer)
  adds a second `SEP`; BERT WordPiece models give the document half token type 1. Over-long pairs shorten the
  longer text first and the response counts them in `nexus.truncated_pairs`.
- **Encoder** (`crates/nexus-runtime/src/encoder_bert.rs`): `forward_typed` adds the token-type rows; Jina adds the
  ALiBi bias `-m_h |i - j|` per head (`jina_alibi_slopes`, including Hugging Face's halving of the extra slopes for
  12 heads); ModernBERT runs pre-LN blocks, uses the local RoPE base (10,000) and a symmetric `|i - j| <= 64` window
  on two layers in three and the global base (160,000) on every third, then a final LayerNorm.
- **Head** (`BertEncoder::score`): pool, `cls` + bias, activation, optional `cls.norm`, optional `cls.output`.
- **Route** (`server.rs`, `handle_v1_rerank`): when the model is a reranker, each document is scored natively and
  the answer carries `"nexus": {"method": "cross-encoder"}`; embedding models keep the bi-encoder path, labelled
  `bi-encoder-cosine`.
- **Tokenizers** (`tokenizer.rs`, `build_hf_bpe`): for `tokenizer.ggml.pre` = `jina-v1-en` (NFC + lowercase,
  `Whitespace`, character BPE with `<unk>`) and `modern-bert` (NFC, GPT-2 byte-level regex, byte-level BPE), built
  from the model's own vocabulary and merges with the pinned `tokenizers` crate.
- **Qwen3-Reranker** (`rerank_pair_yes_no`, `engine.rs`): the GGUF carries a prompt template and a two-row head
  `cls.output.weight` for the labels `yes` and `no`. The runtime puts the query and the document into the template, runs the
  decoder, and applies the final norm and the head to the last token. `relevance_score` is the probability of "yes", from 0
  to 1, and the answer says `"method": "yes-no-reranker"`. A long document is shortened; a query that leaves no room for a
  document is refused.
- **SentencePiece unigram** (`tokenizer.rs`, `build_unigram`): for `tokenizer.ggml.model` = `t5`, built from the tokens, the
  scores and the character map (`precompiled_charsmap`) of the file.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Crafted GGUF makes the runtime allocate without bound | geometry caps (layers, width, window <= 8192, labels <= 64, head rows <= 4096) checked at convert and again at load | CWE-400, NIST SC-5 |
| Unknown tensors silently ignored, giving wrong scores | every tensor must be in `expected_encoder_tensors`; a `cls.*` tensor without `cls.weight` is refused | CWE-20, CWE-754, NIST SI-10 |
| Token-type ids index outside the table | ids checked against the table size before `index_select` | CWE-129 |
| Huge request texts | query and each document capped at `MAX_PROMPT_BYTES`; at most 127 documents per call; pair length capped at the model's exact length | CWE-400 |
| NaN/Inf scores ranked as real | non-finite hidden states or logits are refused | CWE-754 |
| Unknown tokenizer handled by the wrong path | only `bert`, `jina-v1-en`, `modern-bert` and `t5` encoder tokenizers are accepted at convert; others are refused | CWE-20 |
| A document that spells `</s>` or `<\|im_end\|>` to forge the end of its part | control tokens come from the runtime and the model's template only; the two texts are encoded as plain text | CWE-74 |
| A crafted character map that sends the tokenizer library outside of its table | `crates/nexus-ollama/src/charsmap.rs` follows every reachable node first and refuses the file | CWE-125 |
| A yes/no head with other labels, which would rank backwards | only the labels `yes`, `no` in this order are accepted | CWE-754 |
| Leaking paths in errors | errors name tensors and families only | CWE-209 |

No new dependencies, no `unsafe`, no network access at run time.

## 4. How to use it

```bash
# 1. Put a reranker GGUF in the models folder (direct load, no conversion), e.g. made with llama.cpp's converter:
#    python convert_hf_to_gguf.py ms-marco-MiniLM-L6-v2 --outtype f32 --outfile ms-marco-MiniLM-L6-v2.f32.gguf
# 2. Serve and rerank (Cohere / Jina shape):
nexus-runtime serve --models-dir ~/models &
curl -s localhost:11436/v1/rerank -H 'content-type: application/json' -d '{
  "model": "ms-marco-MiniLM-L6-v2.f32",
  "query": "What is the capital of France?",
  "documents": ["Paris is the capital of France.", "Bananas are rich in potassium."],
  "top_n": 1
}'
# -> {"results":[{"index":0,"relevance_score":7.75,...}],"nexus":{"method":"cross-encoder",...}}
```

`relevance_score` is the raw logit (higher is more relevant), as llama.cpp's server reports it. Apply a sigmoid
yourself if you need a 0..1 value. `/v1/embeddings` on a reranker answers "this model is a reranker".

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| candle-core, candle-nn | 0.11.1 (already pinned) | encoder math | no new crate |
| tokenizers | 0.23.2 (already pinned) | WordPiece, Jina and ModernBERT BPE | no new crate |

Test tools only (not shipped): transformers 5.27.1 + torch 2.15.0 CPU for the float64 references; llama.cpp
`convert_hf_to_gguf.py` (commit `e3473aa`) to make GGUFs from Hugging Face checkpoints.

## 6. Limitations and known risks

- **Jina v1 GGUFs drop the pooler.** Hugging Face `JinaBertForSequenceClassification` applies `bert.pooler.dense` +
  tanh before the classifier, but llama.cpp's converters drop the pooler weights, so such a GGUF computes
  `tanh(classifier(h0))`. NEXUS runs the GGUF exactly as written (matches that graph to 1e-6); its ranking agreed with
  the full model on all 36 pair comparisons of the test set, but its scores are not the published model's scores.
- Jina v2 and ModernBERT *embedding* models
  (no head) go through the same encoder but have no archived reference run yet (PRC-14b).
- Rerank of `n` documents runs `n` encoder passes one after another on the CPU (MiniLM ~0.04 s per pair,
  ModernBERT-base ~0.15-0.5 s per short pair on 4 vCPU). Attention is O(n^2) per head.
- Quantised files give other scores than the original. bge-reranker-v2-m3 in Q4_0 differs by up to 0.85 from the scores on
  its model page, with the same order. Prefer Q8_0 or F16.
- Scores of a cross-encoder (raw logit) and of Qwen3-Reranker (0 to 1) cannot be compared with each other.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `this model is a reranker: score query/document pairs with /v1/rerank` | Use `/v1/rerank`, not `/v1/embeddings`. |
| `classification head has 'cls.*' tensors but no 'cls.weight'` | Damaged or unusual file; re-convert it. |
| `classifier pooling type N is not supported` | Only CLS (2) and mean (1) heads run. |
| `encoder geometry: classification head out of range` | Unknown `classifier.activation` (tanh, gelu, silu, identity are accepted) or too many labels. |
| `embedding encoder tokenizer 'gpt2' is not supported ...` | A BPE encoder tokenizer other than `jina-v1-en` / `modern-bert`. |
| `tokenizer character map: ...` | The file is damaged; download it again. |
| `the query is too long for this reranker` | Shorten the query. Only the document is cut automatically. |
| `'<family>' encoder: tensor '...' is not part of the supported encoder graph` | A variant with extra tensors (QK norms of Jina code models, or MoE experts in a family without them). |

## 8. Test evidence

`cargo test --release -p nexus-runtime --test rerank_real` against float64 references (9 pairs including accents,
CJK and a 190-token pair; identical token ids; same order on all 36 pair comparisons):

| Model | Max abs logit difference | Run |
|---|---|---|
| ms-marco-MiniLM-L6-v2 (F32 GGUF) vs Hugging Face float64 | 3e-6 | [`2026-12-12_132937Z_runtime-rerank_f151346`](../../HistoryTest/runs/2026-12-12_132937Z_runtime-rerank_f151346/RUN.md) |
| gte-reranker-modernbert-base (F32 GGUF) vs Hugging Face float64 | 6e-6 | [`2026-12-12_132940Z_runtime-rerank_f151346`](../../HistoryTest/runs/2026-12-12_132940Z_runtime-rerank_f151346/RUN.md) |
| jina-reranker-v1-tiny-en (F16 GGUF) vs independent NumPy float64 (GGUF graph) | 1e-6 | [`2026-12-12_132945Z_runtime-rerank_f151346`](../../HistoryTest/runs/2026-12-12_132945Z_runtime-rerank_f151346/RUN.md) |

`cargo test -p nexus-runtime --test search_models_real` compares real files with the examples on their model pages
(2026-12-26, run [`2026-12-26_231906Z_review-faults_1d5d1cf`](../../HistoryTest/runs/2026-12-26_231906Z_review-faults_1d5d1cf/RUN.md)):

| Model | On the model page | NEXUS |
|---|---|---|
| bge-reranker-v2-m3 (Q4_0) | -5.65, -8.19, 5.26 | -5.33, -7.60, 4.41 |
| Qwen3-Reranker-0.6B (Q8_0), logit of "yes" minus "no" | 7.63, -11.38 | 7.27, -12.00 |

Unit tests: `encoder::tests`, `encoder_bert::tests::jina_alibi_slopes_match_reference_rule`, `tokenizer::tests`.
