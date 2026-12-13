# Picture prompts in the prefix cache (BSL-17, opt-in, exact)

Attribution: the design follows Basalt's media checkpoints (Jesús Gulfo, MIT, `docs/architecture/serving.md`: "A
prompt with multiple media blocks also checkpoints immediately before the final block, alongside the existing
checkpoint after it"; image keys from content and token position; commit 2b9ba7f). The NEXUS code
(`crates/nexus-runtime/src/prefix_media.rs` and the hooks in `engine.rs`) was written from that description; no code
was copied. Licence text: `third_party/licenses/basalt-MIT.txt`.

## 1. Overview

The prompt prefix cache (LC-40) lets a chat turn reuse the KV rows of earlier turns. Prompts with pictures were never
cached: each picture is a run of placeholder token ids that are the same for every picture, so a cached prefix could
belong to another picture. A follow-up question about the same picture therefore ran the whole prompt again,
including every picture row.

With `NEXUS_PREFIX_MEDIA=1` a prompt with pictures is cached under a **media key**, in which each picture's positions
carry a hash of that picture's content:

- same pictures, new question: everything up to the question is reused, pictures included (Basalt's checkpoint after
  the media block);
- last picture changed: everything before that picture is reused (Basalt's extra checkpoint before the final block);
- a different picture never matches.

The picture encoder's own output was already reused for an identical picture (NNS-4, `reuse_images`); this item adds
the language model's rows for the picture and the text around it. Output is unchanged.

## 2. How it works

```mermaid
flowchart LR
  P[prompt ids + picture spans] --> K[media key: picture positions = MEDIA_BIT + 31 bits of SHA-256 of picture content and position]
  K --> L[prefix cache: longest common prefix of keys, row-exact]
  L --> S[snap: never end inside a picture]
  S --> R[reuse rows 0..k, prefill k..end]
  R --> I[after prefill: store the prompt under its key, RAM only]
```

- **Key** (`prefix_media::media_key`). A picture's digest is SHA-256 over its row count, every embedding value's
  bits, its token grid (Qwen2-VL M-RoPE) and its DeepStack rows (Qwen3-VL). Each picture position gets
  `0x8000_0000 | 31 bits of SHA-256(digest, position)`. Text positions keep their token ids. Token ids never have the
  top bit set, so a key never equals text. Pictures shorter than 8 positions, overlapping spans or odd ids mean the
  prompt is not keyed (plain uncached prefill, as before).
- **Lookup** (`engine.rs` `media_prefix_attach`). Runs once when the session starts, on the same gates as text
  prompts: prefix cache on, attention-only model, no adapter. The cache returns the longest common prefix of keys
  (at most the prompt minus one token). Text prompts round that down to whole 16-token KV pages; media keys use the
  exact row count, because a picture often ends mid-page. That is safe because KV pages are copy-on-write (a shared
  partial page is copied before the session writes into it, as speculative rollback already relies on).
- **Snap** (`prefix_media::snap_to_spans`). Picture positions can attend to each other in both directions (Gemma 3),
  so a partial picture is never reused: a match that ends inside a picture moves back to that picture's first
  position, repeatedly if that lands inside an earlier picture.
- **Store.** After prefill the session's rows are inserted under the media key (every row, not only whole pages).
  Entries with media keys are marked as already persisted, so the NXDB-32 disk store never writes them.
- **Not changed.** The AR-02 late lookup, AR-20 prefix flights, rewind, linger and the disk store still skip picture
  prompts. Text prompts behave exactly as before (whole pages, same keys).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Another user's or another picture's KV reused for this picture (wrong answer, information leak through the answer) | Pictures matched by SHA-256 of the exact embedding bits, grid and DeepStack rows, per position; at least 8 positions x 31 bits must match; placeholder ids never take part | CWE-345, CWE-200 |
| A reused prefix ending inside a picture (rows that depend on later picture rows) | Snap to the picture's first position before any row is reused | CWE-664 |
| A key colliding with a text token, or used as model input | Keys have the top bit set (no vocabulary is that large); keys are used only for cache matching, never fed to the model | CWE-129 |
| Picture-derived KV written to disk | Media entries are never persisted (RAM only) | CWE-312 |
| Shared pages changed by another session | Pages are copy-on-write `Arc`s; truncation clones the entry's handles only | CWE-362 |
| Timing side channel on a shared runtime | Same as the text prefix cache: a hit shows in the time to first token, so runtimes shared by several people keep the prefix cache off (`--profile p2p-ai`, batching); this switch is off by default too | CWE-208 |
| Memory | Same entry, token and byte caps as the text prefix cache (`NEXUS_PREFIX_CACHE`, `NEXUS_PREFIX_CACHE_TOKENS`, `NEXUS_PREFIX_CACHE_MIB`) | CWE-400 |

Secure default unchanged (NIST CM-6): off unless `NEXUS_PREFIX_MEDIA=1`. Hashing uses the crate's existing `sha2`
(RustCrypto); no new dependency.

## 4. How to use it

```bash
# Server: the prefix cache is on by default for served models; add the media switch.
NEXUS_PREFIX_MEDIA=1 nexus-runtime serve --models-dir models

# Ask twice about the same picture (Ollama /api/chat with base64 "images"); the second request reuses the picture
# rows. GET /api/ps shows the counters under nexus_serving.prefix_cache (hits, reused_tokens).

# Library engines: turn the cache on first.
#   engine.enable_prefix_cache(8, 16_384); std::env::set_var("NEXUS_PREFIX_MEDIA", "1");

# Study on a real vision model (answers with the switch on and off are compared):
cargo run --release -p nexus-runtime --example bsl17_media_reuse -- \
  SmolVLM-256M-Instruct-Q8_0.gguf a.png b.png 3
```

## 5. Dependencies

None new. `sha2` (workspace version, RustCrypto) was already used by the crate for integrity hashes. Test model for
the study: `ggml-org/SmolVLM-256M-Instruct-GGUF` Q8_0 + f16 projector (Apache-2.0, `scripts/real/fetch_models.py
smolvlm-256m-gguf`, pinned by revision and SHA-256).

## 6. Limitations and known risks

- **What is saved is the language model's prefill of the picture and the text before the question.** The picture
  encoder is skipped already by NNS-4 for identical pixels. Gains grow with picture count, picture size (tokens) and
  model size: on SmolVLM-256M the first token of a follow-up came 18x sooner, the whole 24-token reply 14 % sooner.
- **Recurrent models** (Mamba, Gated DeltaNet) and requests with an adapter are not cached, as for text.
- **Late lookup and prefix flights** do not apply to picture prompts yet: two identical picture requests that start
  together both compute.
- **Disk:** picture prefixes stay in RAM; a restart loses them.
- **The switch is read when a session starts**; changing it does not affect running sessions.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `reused_tokens` does not grow on a follow-up | prefix cache off (library engine, batching, `p2p-ai` profile), recurrent model, adapter in use, or switch not set | turn the cache on (`NEXUS_PREFIX_CACHE=8`) and set `NEXUS_PREFIX_MEDIA=1` |
| Reuse stops before the picture | the picture's pixels changed (any byte), or its resize differs (different grid) | expected: a different picture is never reused |
| Reuse stops at the start of a picture though the picture is the same | the earlier prompt was cut by the cache's token cap | raise `NEXUS_PREFIX_CACHE_TOKENS` |

## 8. Test evidence

- Synthetic model, two pictures (26 and 20 positions): `crates/nexus-runtime/tests/bsl17_prefix_media.rs`: switch
  off, no reuse; same pictures with a new question reuse 76 rows; changed last picture reuses 56 (exactly up to it);
  changed first picture reuses 21; logits after prefill bit-identical to an uncached engine in every case. Unit tests
  `prefix_media::tests` (3).
- Real model: [`HistoryTest/runs/2026-12-13_233709Z_basalt-wave5_0f17d7e`](../../HistoryTest/runs/2026-12-13_233709Z_basalt-wave5_0f17d7e/RUN.md):
  SmolVLM-256M (64 picture tokens), 3 questions x 2 pictures x 3 reps: 18/18 replies identical with the switch on and
  off; follow-ups that reused 70-81 rows had a first-token median of 14.5 ms vs 267 ms, whole requests (24 tokens)
  1,671 vs 1,950 ms.
