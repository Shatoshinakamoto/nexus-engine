# Native embeddings: real embedding models inside NEXUS (NRT-2, NRT-2b)

## 1. Overview

`/v1/embeddings` and Ollama `/api/embed` now run **real embedding models natively in NEXUS**: EmbeddingGemma
(300M) and Qwen3-Embedding (0.6B, and the larger sizes of the same family) are converted to `.nexus` and run through
the native engine's full forward pass, then pooled, projected and normalised the way the model card says. Before this,
NEXUS answered `/v1/embeddings` with the mean of the chat model's input-token rows (no layers run at all), and the
converter refused embedding GGUFs.

This is stage `NRT-2` of [the native runtime plan](../roadmap/NATIVE-RUNTIME-PLAN.md). Since `NRT-2b`
(2026-12-05) the BERT family runs natively too: `bert` GGUFs (all-MiniLM, BGE and other plain BERT encoders) and
`nomic-bert` GGUFs (nomic-embed-text v1 / v1.5, the default Ollama embedding model) load directly or convert, and run
on their own bidirectional, post-LayerNorm encoder graph with a native WordPiece tokenizer. Cross-encoder rerankers
run natively since 2026-12-12 ([native-rerank.md](native-rerank.md)).

Since 2026-12-26 these files load too: bge-m3 (`bert` with the XLM-RoBERTa tokenizer), nomic-embed-text v2
(`nomic-bert-moe`), and EmbeddingGemma as llama.cpp writes it (`gemma-embedding`). Rerankers:
[native-rerank.md](native-rerank.md).

## 2. How it works

```mermaid
flowchart LR
  A[text from client] --> B[model-card prompt<br/>query or passage]
  B --> C[tokenize + BOS/EOS<br/>truncate to max_tokens]
  C --> D[full forward pass<br/>bidirectional if causal=false]
  D --> E[final norm]
  E --> F[pool: mean / cls / last]
  F --> G[dense.0, dense.1 ... optional]
  G --> H[L2 normalise]
```

- **Conversion** (`crates/nexus-ollama/src/arch.rs`, `gguf_embedding_spec`): a GGUF whose family is in
  `NATIVE_EMBEDDING_FAMILIES` (`gemma3`, `qwen3`, `qwen2`, `llama`) and which declares `<family>.pooling_type` is
  converted as an embedding model. The spec (`EmbeddingSpec`: pooling 1 mean / 2 cls / 3 last, `causal`, the
  `dense.N.weight` projections, `max_tokens`, BOS/EOS) lands in the manifest under `architecture.variant.embedding`.
  The projections must chain from the model width; for a bidirectional model `max_tokens` is the sliding window
  (512 for EmbeddingGemma), so every token sees every other token exactly as the reference does.
- **Engine** (`crates/nexus-runtime/src/engine.rs`, `embed_text`): runs `embeddings_block_hidden` over the whole
  input as one block (all keys appended before any query attends when the model is non-causal), applies
  `output_norm`, pools, runs the dense matvecs and L2-normalises. Returns the vector, the token count and whether the
  input was truncated.
- **Prompts** (`crates/nexus-runtime/src/embed_rerank.rs`, `embedding_prompt`): EmbeddingGemma uses
  `task: search result | query: ...` for queries and `title: none | text: ...` for passages; Qwen3-Embedding uses its
  `Instruct: ... Query:` form for queries and plain text for passages.
- **BERT family** (`NRT-2b`):
  - *Converter* (`crates/nexus-ollama/src/encoder.rs`): `classify_gguf` hands a `bert` / `nomic-bert` GGUF to
    `classify_encoder_gguf`, which reads the geometry into an `EncoderSpec` (`architecture.variant.encoder`), matches
    **every** tensor against `expected_encoder_tensors` by name and shape, and writes a manifest with no decoder
    layers. `emit_encoder_gguf` (in `compiler.rs`) stores the tensors under their GGUF names (F16 / F32 / Q8_0 / Q4_0
    in place) and names `[CLS]` / `[SEP]` as BOS / EOS.
  - *Tokenizer* (`tokenizer.rs`, `build_wordpiece`): the llama.cpp vocabulary (word starts as `\u2581x`,
    continuations bare) is mapped back to WordPiece spelling (`x`, `##x`) and run through the pinned `tokenizers`
    crate's `BertNormalizer` (lowercase, strip accents, clean control characters, space around CJK),
    `BertPreTokenizer` and `WordPiece` (`[UNK]` for words over 100 characters).
  - *Encoder* (`crates/nexus-runtime/src/encoder_bert.rs`, candle, CPU): token rows + segment-0 row (+ learned
    positions for `bert`), LayerNorm, then per block bidirectional attention (`bert`: separate Q/K/V with biases;
    `nomic-bert`: fused QKV, NeoX RoPE base 1000), `x = LN(x + attn)`, MLP (`bert`: GELU-erf; `nomic-bert`:
    `silu(gate) * up`), `x = LN(x + mlp)`. The engine mean- or CLS-pools the last block's output and L2-normalises
    (no extra final norm: the last LayerNorm is it).
  - *Prompts*: nomic-embed-text gets `search_query: ` / `search_document: ` from `prompt_variant`, unless the text
    already starts with a nomic task prefix (as Ollama clients send it); plain BERT gets the raw text.
- **Since 2026-12-26**:
  - *XLM-RoBERTa tokenizer* (`build_unigram`): SentencePiece unigram pieces with the character map of the file, split on white
    space. The token ids equal those of the Hugging Face tokenizer on the test texts.
  - *nomic-embed-text v2*: half of its layers choose 2 of 8 experts per token. The layers and experts are plain GELU
    layers; a file with gate tensors runs as SwiGLU.
  - *EmbeddingGemma from llama.cpp*: the names are read as those of the `gemma3` form (`dense_2`, `dense_3` become `dense.0`,
    `dense.1`), and attention is bidirectional.
  - *Embedding space*: the space id contains a digest of the model. A file without a recorded digest gets one from the names,
    shapes and first bytes of its tensors. Before, all such models shared the text `unpinned-source`, so one document index
    could mix two models. An index made that way asks to be built again.
- **Chat models keep the old path:** a chat model asked for embeddings still uses the token-row mean (tagged in the
  `embedding_space`), so existing callers are not broken. An embedding model refuses chat.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Huge input | text over `MAX_PROMPT_BYTES` refused before tokenizing; tokens truncated to `max_tokens` (at most `MAX_EMBED_BLOCK` = 4096) | CWE-400, NIST SC-5 |
| Malformed model file | pooling types outside mean/cls/last refused; dense projections must chain from the model width; missing `output_norm` refused | CWE-20, CWE-754, NIST SI-10 |
| Silent wrong answer | a zero or non-finite vector is refused instead of returned; a chat request to an embedding model is refused by name | CWE-754 |
| Malformed BERT-family file (`NRT-2b`) | family allow-list (`SUPPORTED_ENCODER_FAMILIES` in `encoder.rs`); geometry bounds (at most 48 layers, width 4096, MLP 16384, 8192 positions, 16 token types; heads divide the width); every tensor matched by name and shape, unknown tensors refused by name; special token ids must lie inside the vocabulary; the encoder re-validates the manifest at load; non-finite hidden states refused | CWE-20, CWE-125, CWE-400, CWE-754, NIST SI-10 |
| Tokenizer work on hostile text (`NRT-2b`) | text capped by `MAX_PROMPT_BYTES`; a word over 100 characters is one `[UNK]`; every id is checked against the vocabulary size (out of range becomes `[UNK]`) | CWE-400, CWE-125 |
| Information in errors | fixed refusal strings; no input text or path echoed | CWE-209, ASVS V7.4 |

No `unsafe`, no new crates (the BERT path uses the already-pinned `candle-core` / `candle-nn` 0.11.1 and
`tokenizers` 0.23.2), weights are data from the digest-verified `.nexus` file or the checked GGUF (CWE-502 not
reachable).

## 4. How to use it

```bash
# 1. Convert (Ollama store or a GGUF file).
nexus-ollama compile embeddinggemma --policy q8_0 -o ~/models/embeddinggemma.nexus
nexus-ollama compile qwen3-embedding:0.6b --policy q8_0 -o ~/models/qwen3-embedding.nexus

# 2. Serve and embed (OpenAI shape).
nexus-runtime serve --models-dir ~/models &
curl -s localhost:11436/v1/embeddings -H 'Content-Type: application/json' \
  -d '{"model": "embeddinggemma", "input": ["Cats purr by vibrating their larynx.", "Stock markets fell today."]}'
curl -s localhost:11436/v1/embeddings -H 'Content-Type: application/json' \
  -d '{"model": "embeddinggemma", "prompt_variant": "query", "input": "How do cats purr?"}'

# 3. Ollama shape.
curl -s localhost:11436/api/embed -H 'Content-Type: application/json' \
  -d '{"model": "qwen3-embedding", "input": "How do cats purr?"}'

# 4. BERT family (NRT-2b): put the GGUF in the models folder as it is (no conversion needed).
cp ~/.ollama/models/blobs/<nomic-embed-text blob> ~/models/nomic-embed-text.gguf   # or any bert / nomic-bert GGUF
python3 -I scripts/real/fetch_models.py fetch all-minilm-l6-v2-gguf               # pinned plain-BERT test model
curl -s localhost:11436/v1/embeddings -H 'Content-Type: application/json' \
  -d '{"model": "nomic-embed-text", "prompt_variant": "query", "input": "How do cats purr?"}'
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| candle-core, candle-nn | 0.11.1 (already pinned) | BERT-family encoder math (`NRT-2b`) | no new crate; see earlier security log entries |
| tokenizers | 0.23.2 (already pinned) | `BertNormalizer`, `BertPreTokenizer`, `WordPiece` (`NRT-2b`) | no new crate; see earlier security log entries |

The decoder-family path uses the engine's own kernels only.

## 6. Limitations and known risks

- Supported: decoder-family embedders (Gemma 3, Qwen 2/3, Llama) and, since `NRT-2b`, `bert` and `nomic-bert`.
  Since PRC-14 (2026-12-12) `jina-bert-v2` and `modern-bert` encoders and cross-encoder rerankers run natively too
  ([native-rerank.md](native-rerank.md)). Still refused, both when a file is converted and when it
  is loaded as it is: `jina-bert-v3`, `neo-bert`, `t5encoder`. `/v1/rerank` on an embedding model is cosine over embeddings; on a
  reranker model it is the cross-encoder.
- BERT-family limits: uncased tokenization only (lowercase + accent stripping, as nomic-embed, MiniLM and BGE were
  trained); a cased BERT would get lowercased input. Mean and CLS pooling only; sentence-transformers `Dense`
  projections on a BERT are refused. Segment 0 only (no sentence-pair input). Attention runs one head at a time on
  the CPU (MiniLM about 0.03 s, nomic about 0.1 s per short text on 4 vCPU).
- Inputs longer than `max_tokens` are truncated; the response counts the tokens used in `usage.prompt_tokens`,
  and `nexus_truncated_inputs` says how many inputs were cut. At most 4,096 tokens are read, also for bge-m3 (8,192). EmbeddingGemma's limit is 512 tokens, MiniLM's 512, nomic-embed-text's
  2048.
- Query vs passage prompts: `/v1/embeddings` takes `"prompt_variant": "query"` or `"passage"` (the default);
  `/api/embed` always embeds passages; the rerank route embeds its query as a query and its documents as passages.
- CPU speed (4 vCPU): about 0.2 s per short text for EmbeddingGemma q8_0 and about 0.5 s for Qwen3-Embedding 0.6B (32 texts in 5.4 s and 17.2 s in the real run).

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `this is an embedding model: it turns text into vectors (use /v1/embeddings) and cannot chat` | Use `/v1/embeddings` or `/api/embed` with this model. |
| `embedding pooling type N is not supported` at convert | The GGUF declares a pooling the engine does not implement; only mean, cls and last are supported. |
| `embedding projection 'dense.N.weight' does not chain from width W` | The projection tensors are damaged or of another layout; re-download the model. |
| `embedding input exceeds safety limit` | Split the text; one input must stay under the prompt byte cap. |
| `'<family>' encoder: tensor '...' is not part of the supported encoder graph` | The BERT-family file has tensors that this encoder does not run; that variant is not supported yet. |
| `encoder tensor '...' has shape ...` / `encoder geometry: ...` | The file does not match its own metadata; re-download it. |
| `embedding encoder tokenizer 'X' is not supported` | WordPiece (`bert`), SentencePiece unigram (`t5`) and the two BPE kinds in [native-rerank.md](native-rerank.md) are supported. |

## 8. Test evidence

- `cargo test -p nexus-runtime --test search_models_real` against the examples on the model pages (2026-12-26, run [`2026-12-26_231906Z_review-faults_1d5d1cf`](../../HistoryTest/runs/2026-12-26_231906Z_review-faults_1d5d1cf/RUN.md)):

  | Model | On the model page | NEXUS |
  |---|---|---|
  | bge-m3 (Q8_0) | 0.6265, 0.3477, 0.3499, 0.6780 | 0.6254, 0.3479, 0.3496, 0.6788 |
  | nomic-embed-text v2 (Q4_0) | 0.9118 | 0.8995 |
  | EmbeddingGemma 300M (Q8_0, llama.cpp) | 0.3011, 0.6359, 0.4930, 0.4889 | 0.3005, 0.6359, 0.4934, 0.4892 |

  bge-m3 in Q4_0 gave 0.688 for the first pair, so low-bit files of this model are not advised.

- Real run [`2026-11-30_074833Z_runtime-embeddings_4bf28a3`](../../HistoryTest/runs/2026-11-30_074833Z_runtime-embeddings_4bf28a3/RUN.md):
  `tests/real/runtime/test_embeddings_real.py` through `nexus-runtime serve` (6 passed) plus
  `cargo test --release -p nexus-runtime --test embeddings_native` with real models (2 passed). On a fixed
  16-question retrieval set: EmbeddingGemma recall@1 1.0 (MRR 1.0), Qwen3-Embedding recall@1 1.0 (MRR 1.0); the old
  token-row mean of Gemma 3 4B scored recall@1 0.6875 (MRR 0.742). Vectors are unit length and deterministic;
  `/api/embed` gives the same vectors; chat on an embedding model is refused.
- `NRT-2b`, nomic-embed-text v1.5 (F16) against an independent float64 NumPy reference (own GGUF reader, own
  WordPiece): [`2026-12-05_201713Z_runtime-embed_8576f21`](../../HistoryTest/runs/2026-12-05_201713Z_runtime-embed_8576f21/RUN.md),
  token ids identical on 8 texts (accents, CJK, punctuation, an over-long word), worst cosine 0.999999, max |diff|
  below 5e-7; three queries rank their own document first.
- `NRT-2b`, all-MiniLM-L6-v2 against a reference built from the **Hugging Face F32 safetensors and vocab.txt** (no
  GGUF involved): F16 GGUF [`2026-12-05_201728Z_runtime-embed_8576f21`](../../HistoryTest/runs/2026-12-05_201728Z_runtime-embed_8576f21/RUN.md)
  worst cosine 0.9999995, max |diff| 9e-5; Q8_0 GGUF [`2026-12-05_201729Z_runtime-embed_8576f21`](../../HistoryTest/runs/2026-12-05_201729Z_runtime-embed_8576f21/RUN.md)
  worst cosine 0.99963, max |diff| 0.0047 (quantisation; bounds 0.999 / 0.01 stated before the run).
- `NRT-2b` through `nexus-runtime serve`: [`2026-12-05_201737Z_runtime-embed_8576f21`](../../HistoryTest/runs/2026-12-05_201737Z_runtime-embed_8576f21/RUN.md),
  `tests/real/runtime/test_encoder_embeddings_real.py` 4 of 4: recall@1 1.0 (MRR 1.0) for nomic-embed-text and
  MiniLM Q8_0 on the 16-pair set, `/api/embed` equal to `/v1/embeddings`, no double nomic prefix, chat refused,
  a 2000-word input cut to MiniLM's 512 positions.
- Unit tests: `encoder::tests` (geometry bounds, expected tensors), `encoder_bert::tests::neox_rotation_preserves_norm`,
  `tokenizer::tests::wordpiece_matches_bert_rules`.
- Regression after `NRT-2b`: [`201752Z`](../../HistoryTest/runs/2026-12-05_201752Z_runtime_8576f21/RUN.md): 1047 passed, 1 failed (a stale safeguard count from earlier drive-safeguards work, fixed and rerun in [`202509Z`](../../HistoryTest/runs/2026-12-05_202509Z_runtime_8c51869/RUN.md)).
