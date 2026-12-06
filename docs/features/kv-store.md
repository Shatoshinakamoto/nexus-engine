# Compressed KV pages: FP16 and int8 with centered keys (opt-in, `RTM-8` / `AR-21`)

Attribution: from the Arena (arena.ai) `arena-nexus-engine` research (NX-08 smaller KV, NX-18 centered residuals /
softmax gauge), measured first in the arena ideas lab ([catalogue](../research/arena-ideas-catalog.md) L5). Code:
`crates/nexus-runtime/src/kv_store.rs`. Delete that file and the `store`/`centre` fields in `KvLayerCache` to
remove it.

## 1. Overview

During generation the runtime keeps every past token's keys and values (the KV cache) in `f32` pages of 16 tokens.
At long contexts this cache is a large part of memory. For example, Qwen2.5-0.5B uses 31.8 MB for 1,245 tokens, and
a 32K context of a 7B model is gigabytes. Two opt-in page formats shrink it:

| `NEXUS_KV_DTYPE` | Stored per value | Memory vs `f32` | Greedy tokens vs `f32` (real runs) |
|---|---|---|---|
| `f32` (default) | 4 bytes | 100% | exact |
| `f16` | 2 bytes | 50% | identical on 12 of 12 prompts |
| `int8c` | 1 byte + one 4-byte scale per token and head | about 28% | identical on all 4 long prompts, drifts on some short ones |

## 2. How it works

```mermaid
flowchart LR
  P[k, v of one token] --> W{page format}
  W -- f32 --> A[copy]
  W -- f16 --> B[round to half; page widens to f32 if a value is > 65504]
  W -- int8c --> C[keys: subtract centre c; per head absmax/127 scale; int8 codes]
  A & B & C --> S[(pages, shared copy-on-write with the prefix cache)]
  S --> R[read for attention: f32 pages borrowed, others rebuilt as f32]
  R --> K[unchanged attention kernel]
```

- **Centered keys (int8c).** The first page (16 tokens) stays exact `f32`. When it is full, its mean key `c` (per
  layer) becomes the centre. Later keys are stored as `q(k - c)` and read back as `q * scale + c`.
- **Why the centre helps.** Many models add a large bias to keys: Qwen's `k_proj` has one. That bias makes per-token
  absmax scales coarse. Taking it out first leaves only the varying part to quantize. Measured: top-1 agreement
  improved from 89-95% to 95-98% (lab L5c).
- **Why the centre must be added back.** A shift `c` added to every key changes each score by `q.c`. That is a
  constant for one query, so softmax ignores it. But it only cancels when **all** keys carry the same shift. The lab
  showed that shifting only some of them breaks generation (top-1 agreement fell to 14-20%), so the read path
  always restores `c`.
- **Kernel unchanged.** Reads rebuild `f32` pages, so the attention arithmetic and its order are exactly those of
  the default path. Only the stored values differ. Default `f32` pages are borrowed with no copy, so the default
  path does no extra work beyond one small vector per layer.
- **Prefix cache.** Pages stay copy-on-write. A prefix hit carries the cache's format and centre with it, and a
  test checks that a warm int8c hit gives the same tokens as a cold int8c run.
- **Not changed.** MLA latent caches (DeepSeek-style) always stay `f32`.

## 3. How it is secure

Threat model: no new trust boundary. Values come from the model's own projections in the same process, and the
format is never written to disk or parsed from outside.

| Control | Threat | Reference |
|---|---|---|
| Default stays exact `f32`; compression only by explicit opt-in | silent answer changes | NIST CM-6, CISA Secure by Design (secure defaults) |
| f16 pages widen to `f32` instead of overflowing to infinity | NaN/inf propagation, wrong answers | CWE-681, CWE-190 |
| Non-finite inputs give a zero scale and zero codes; a non-finite centre is not used | NaN poisoning, panics | CWE-20, CWE-754 |
| All indexing is slice-bounds-checked; no `unsafe` | out-of-bounds reads or writes | CWE-125, CWE-787 |
| Unknown `NEXUS_KV_DTYPE` falls back to `f32` with a fixed warning that does not echo the value | log injection | CWE-117 |
| Copy-on-write kept for shared pages | one session's tokens leaking into another's | CWE-200 |

## 4. How to use it

```bash
NEXUS_KV_DTYPE=f16   nexus-runtime run model.nexus --prompt "..." --json   # kv_cache_bytes halves
NEXUS_KV_DTYPE=int8c nexus-runtime serve ...                               # every new session uses int8c
```

From Rust: `engine.set_kv_store(nexus_runtime::kv_store::KvStore::F16)`. This affects sessions created afterwards.
`GenSession::kv_stored_bytes()` reports the real stored bytes.

**When to use which:**
- `f16` is the safe choice when memory is tight.
- `int8c` suits long contexts where memory decides whether the request fits at all.
- Keep `f32` when bit-exact reproducibility matters.

## 5. Dependencies

No new crates. f16 conversion uses `nexus_ollama::quant::{f32_to_f16, f16_to_f32}` (round to nearest even, already in
the workspace). For speed, reads go through a 64K-entry lookup table that gives identical values.

## 6. Limitations and known risks

- **Speed cost.** Every step rebuilds the compressed pages of each layer as `f32` before attention.
  - Measured on long prompts (1.1-1.4K tokens), Qwen2.5-0.5B runs at 0.89x (f16) and 0.91x (int8c) of the `f32`
    speed.
  - SmolLM2-135M runs at about 0.47-0.50x: a small model spends a larger share of its time in attention.
  - The next step is an attention kernel that reads f16/int8 pages directly (`AR-21b`).
- **int8c drifts on short prompts.** Only page 0 is exact, and its 16-token mean is a rough centre at the start.
  Greedy tokens matched on 3 of 8 short-prompt runs and on 4 of 4 long-prompt runs.
- **Quality is not fully tested.** The token checks are greedy agreement with `f32`, not a task-quality benchmark.
  Run a task check before making `int8c` a default anywhere.
- **Accounting.** `kv_cache_bytes` / `memory_bytes` now report stored bytes for compressed formats, including the
  tail-page slack. For `f32` they report tokens times stride, as before.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `NEXUS_KV_DTYPE not one of f32|f16|int8c; using f32` | typo in the value | use one of the three names |
| int8c answers differ for short prompts | centre from 16 tokens only | use `f16`, or accept the drift |
| decode slower than before | pages rebuilt per step | expected for now (`AR-21b`); use `f32` if speed matters more than memory |

## 8. Test evidence

- `kv_store::tests` (3 unit tests):
  - format names;
  - f16 round trip and overflow widening;
  - int8c error bound and non-finite input.
- `compressed_kv_pages_shrink_memory_and_keep_generating` in `crates/nexus-runtime/tests/runtime_integration.rs`:
  - f16 bytes are exactly half;
  - f16 keeps the greedy tokens;
  - int8c is below f16;
  - an int8c prefix-cache hit gives the same tokens as a cold run.
- `tests/real/runtime/test_kv_store_real.py` on real checkpoints. Gates were fixed before the first run.
  - [2026-12-06_072854Z_runtime-kv-store_7935d4a](../../HistoryTest/runs/2026-12-06_072854Z_runtime-kv-store_7935d4a/RUN.md): final build, 6 of 6 tests pass.
  - [2026-12-06_071323Z_runtime-kv-store_6699f5f](../../HistoryTest/runs/2026-12-06_071323Z_runtime-kv-store_6699f5f/RUN.md): the earlier build before table reads (same tokens, slower f16).
- Lab origin: [2026-12-06_064725Z_arena-idea-lab_bc4458e](../../HistoryTest/runs/2026-12-06_064725Z_arena-idea-lab_bc4458e/RUN.md) (L5).
