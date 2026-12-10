# Document embedding and re-index (UNX-RUN-14, UNX-RUN-26)

## 1. Overview

The retrieval index (`POST /v1/nexus/documents/*`) used to hold only vectors that a caller computed somewhere else
and attached by hand. Now the runtime embeds documents and memories itself with a native embedding model (for
example MiniLM or nomic-embed-text), answers plain-text queries with citations, and records which embedding space
the vectors belong to. When the embedder changes, a visible re-index job rebuilds every vector. Vectors from two
different spaces are never mixed in one index.

## 2. How it works

```mermaid
flowchart LR
  A[ingest / remember with embed_model] --> J[embed job on the job queue]
  E[POST /v1/nexus/documents/embed] --> J
  J -->|begin_space: other space drops all vectors| I[(document index)]
  J -->|batches of 16, progress per text| I
  Q[vector-search with query + model] -->|same space check, query prompt| I
```

- **Embedding space.** `embed_rerank::embedding_space` describes a model's space (model digest, width, pooling,
  L2 normalisation and prompt variant, hashed into a `space_id`). The index stores the space of its vectors.
- **Embed job** (`JobKind::Embed`, unit `texts`, `jobs::run_embed_job`):
  1. loads the model;
  2. calls `begin_space`. A different space drops every stored vector, including caller vectors of unknown
     provenance, so everything is embedded again;
  3. embeds the texts that have no vector in batches of 16 (passage prompt). It reports progress per text and
     checks for a cancel between batches;
  4. attaches each vector only while the index is still in the job's space.
- **Routes:**
  - `POST /v1/nexus/documents/embed {model, scope}`. The scope is `documents`, `memories` or `all`. The route answers
    202 with the job, `space`, `previous_space` and `reindex` (true when the embedder changed).
  - `ingest` and `remember` take an optional `embed_model` and queue the job right after storing the text.
  - `vector-search` takes `query` + `model` instead of `vector`. The query is embedded with the model's search-query
    prompt, and the model's passage space must equal the index space.
  - `attach` and `vector-search` with a raw `vector` need `space_id` once the runtime's embedder owns the index.
  - `GET /v1/nexus/documents/stats` shows `embedding_space` and `pending_embeddings`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Mixed vector spaces give wrong, silently degraded answers | `space_id` recorded; mismatches refused by name; a new space drops every old vector | UNX-RUN-26, UNX-SR-11, CWE-20, NIST SP 800-53 SI-10 |
| Path tricks in the model name | `validate_model_name` before anything loads | CWE-22 |
| Unknown scope values | allow-list `documents` / `memories` / `all`; anything else is 400 | CWE-20 |
| Resource exhaustion | index caps (`MAX_VECTORS` 8192, chunk and document caps), batches of 16, query at most 8192 characters, cancel between batches | CWE-400 |
| Leaking internals in errors | jobs fail with fixed text; refusals are short codes | CWE-209 |

## 4. How to use it

```bash
# Ingest and embed at once
curl -s -H 'content-type: application/json' localhost:11434/v1/nexus/documents/ingest \
  -d '{"name":"notes.txt","text":"Volcanoes erupt when magma rises...","embed_model":"minilm"}'
# Ask in plain text (citations in the answer)
curl -s -H 'content-type: application/json' localhost:11434/v1/nexus/documents/vector-search \
  -d '{"query":"why does lava come out","model":"minilm","k":3}'
# Switch embedder: the answer says reindex true and the job rebuilds every vector
curl -s -H 'content-type: application/json' localhost:11434/v1/nexus/documents/embed \
  -d '{"model":"nomic-embed-text","scope":"all"}'
```

## 5. Dependencies

No new crate. Uses the native embedders (`embed_rerank.rs`) and the job queue (`jobs.rs`).

## 6. Limitations and known risks

- The index is in memory only. It is gone after a restart, and so are its vectors.
- A re-index makes vector search return nothing until the job finishes. Full-text search keeps working.
- Image-only pages still need an `nx:ocr` backend (UNX-RUN-14 stays partial on text recognition).

## 7. Troubleshooting

| Answer | Meaning / fix |
|---|---|
| `index-has-no-runtime-embeddings` | Run `POST /v1/nexus/documents/embed` (or ingest with `embed_model`) first. |
| `embedding-space-mismatch:-32007` | The query model is not the index's embedder. Query with that model, or re-embed with the new one. |
| `embedding-space-mismatch:index-space=...` on attach | Pass `space_id` of the index, or let the runtime embed. |
| Job `failed: the embedding model could not be loaded` | Check the model name in the models folder. |

## 8. Test evidence

- Live 13/13 with MiniLM and Qwen2.5-0.5B, plus 1106 library tests:
  [`HistoryTest/runs/2026-12-08_044540Z_documents-embed_0c596b1`](../../HistoryTest/runs/2026-12-08_044540Z_documents-embed_0c596b1/RUN.md).
