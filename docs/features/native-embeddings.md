# Native embeddings: real embedding models inside NEXUS (NRT-2)

## 1. Overview

`/v1/embeddings` and Ollama `/api/embed` now run **real embedding models natively in NEXUS**: EmbeddingGemma
(300M) and Qwen3-Embedding (0.6B, and the larger sizes of the same family) are converted to `.nexus` and run through
the native engine's full forward pass, then pooled, projected and normalised the way the model card says. Before this,
NEXUS answered `/v1/embeddings` with the mean of the chat model's input-token rows (no layers run at all), and the
converter refused embedding GGUFs.

This is stage `NRT-2` of [the native runtime plan](../roadmap/NATIVE-RUNTIME-PLAN.md). BERT-family embedders
(nomic-embed-text, bge, all-MiniLM) and cross-encoder rerankers are the next part (`NRT-2b`).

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
- **Chat models keep the old path:** a chat model asked for embeddings still uses the token-row mean (tagged in the
  `embedding_space`), so existing callers are not broken. An embedding model refuses chat.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Huge input | text over `MAX_PROMPT_BYTES` refused before tokenizing; tokens truncated to `max_tokens` (at most `MAX_EMBED_BLOCK` = 4096) | CWE-400, NIST SC-5 |
| Malformed model file | pooling types outside mean/cls/last refused; dense projections must chain from the model width; missing `output_norm` refused | CWE-20, CWE-754, NIST SI-10 |
| Silent wrong answer | a zero or non-finite vector is refused instead of returned; a chat request to an embedding model is refused by name | CWE-754 |
| Information in errors | fixed refusal strings; no input text or path echoed | CWE-209, ASVS V7.4 |

No `unsafe`, no new crates, weights are data from the digest-verified `.nexus` file (CWE-502 not reachable).

## 4. How to use it

```bash
# 1. Convert (Ollama store or a GGUF file).
nexus-ollama compile embeddinggemma --policy q8_0 -o ~/models/embeddinggemma.nexus
nexus-ollama compile qwen3-embedding:0.6b --policy q8_0 -o ~/models/qwen3-embedding.nexus

# 2. Serve and embed (OpenAI shape).
nexus-runtime serve --models-dir ~/models &
curl -s localhost:11434/v1/embeddings -H 'Content-Type: application/json' \
  -d '{"model": "embeddinggemma", "input": ["Cats purr by vibrating their larynx.", "Stock markets fell today."]}'
curl -s localhost:11434/v1/embeddings -H 'Content-Type: application/json' \
  -d '{"model": "embeddinggemma", "prompt_variant": "query", "input": "How do cats purr?"}'

# 3. Ollama shape.
curl -s localhost:11434/api/embed -d '{"model": "qwen3-embedding", "input": "How do cats purr?"}'
```

## 5. Dependencies

No new crates; the engine's own kernels do all the math.

## 6. Limitations and known risks

- Decoder-family embedders only (Gemma 3, Qwen 2/3, Llama). BERT, nomic-bert and ModernBERT are still refused at
  convert (`NRT-2b`); rerank is still cosine over embeddings, not a cross-encoder.
- Inputs longer than `max_tokens` are truncated (the response reports it); EmbeddingGemma's limit is 512 tokens.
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

## 8. Test evidence

- Real run [`2026-11-30_074833Z_runtime-embeddings_4bf28a3`](../../HistoryTest/runs/2026-11-30_074833Z_runtime-embeddings_4bf28a3/RUN.md):
  `tests/real/runtime/test_embeddings_real.py` through `nexus-runtime serve` (6 passed) plus
  `cargo test --release -p nexus-runtime --test embeddings_native` with real models (2 passed). On a fixed
  16-question retrieval set: EmbeddingGemma recall@1 1.0 (MRR 1.0), Qwen3-Embedding recall@1 1.0 (MRR 1.0); the old
  token-row mean of Gemma 3 4B scored recall@1 0.6875 (MRR 0.742). Vectors are unit length and deterministic;
  `/api/embed` gives the same vectors; chat on an embedding model is refused.
