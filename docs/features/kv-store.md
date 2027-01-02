# Compressed KV pages: FP16, int8 with centered keys, and K8V5 (opt-in, `RTM-8` / `AR-21` / `BSL-16` / `BML-6`)

Attribution: from the Arena (arena.ai) `arena-nexus-engine` research (NX-08 smaller KV, NX-18 centered residuals /
softmax gauge), measured first in the arena ideas lab ([catalogue](../research/arena-ideas-catalog.md) L5). Code:
`crates/nexus-runtime/src/kv_store.rs`. Delete that file and the `store`/`centre` fields in `KvLayerCache` to
remove it.

The `k8v5` format (BSL-16, 2026-12-13) follows Basalt (Jesús Gulfo, MIT, `include/basalt/kernels/kv_k8v5.cuh`,
commit 2b9ba7f): Hadamard-rotated heads, keys as ggml Q8_0 and values as ggml Q5_1. The NEXUS code was written from
that design; no Basalt code was copied (see `third_party/basalt.UPSTREAM.json`, `NOTICE`).

## 1. Overview

During generation the runtime keeps every past token's keys and values (the KV cache) in `f32` pages of 16 tokens.
At long contexts this cache is a large part of memory. For example, Qwen2.5-0.5B uses 31.8 MB for 1,245 tokens, and
a 32K context of a 7B model is gigabytes. Two opt-in page formats shrink it:

| `NEXUS_KV_DTYPE` | Stored per value | Memory vs `f32` | Greedy tokens vs `f32` (real runs) |
|---|---|---|---|
| `f32` (default) | 4 bytes | 100% | exact |
| `f16` | 2 bytes | 50% | identical on 12 of 12 prompts |
| `int8c` | 1 byte + one 4-byte scale per token and head | about 28% | identical on all 4 long prompts, drifts on some short ones |
| `k8v5` | keys 8.5 bits, values 6 bits (f16 scales per 32 values) | about 24% | lossy; see the BSL-16 measurements below |

## 2. How it works

```mermaid
flowchart LR
  P[k, v of one token] --> W{page format}
  W -- f32 --> A[copy]
  W -- f16 --> B[round to half; page widens to f32 if a value is > 65504]
  W -- int8c --> C[keys: subtract centre c; per head absmax/127 scale; int8 codes]
  A & B & C --> S[(pages, shared copy-on-write with the prefix cache)]
  S -- f32 --> K[paged attention kernel, pages borrowed]
  S -- f16/int8c --> D[kv_attention.rs: decode one head row at a time, shared by its query heads]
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
- **Reading in place (AR-21b).** For f16 and int8c, `kv_attention.rs` decodes the key and value rows of one KV head
  into a contiguous per-thread block (reused between calls), once per KV head, and runs the `f32` attention kernel
  (with its exact AVX2 path, LAT-3) on that block for every query head of that GQA group. The decoded values and
  the per-element arithmetic are the same as on rebuilt pages, so results are bit-identical (unit test
  `bit_identical_to_rebuilt_pages`). Default `f32` pages still go to the old kernel with no copy.
- **Threads.** Long spans are split by query head over the matvec pool with the same gate as the `f32` path (LAT-1,
  `NEXUS_ATTN_PARALLEL_MIN_WORK`). `attend_compressed_heads` serves one head range; shards that share a KV head
  each decode its rows. Test `head_shards_join_to_the_same_bits` checks that joined shards match one call.
- **Half decode.** f16 rows are converted with the hardware F16C instruction when the CPU has AVX + F16C
  (`nexus_ternary_kernels::fast_kernels::try_halves_to_f32`), else with a branch-free scalar decoder. Both give the
  exact value for every non-NaN half (test checks all 65,536 patterns; a NaN stays NaN).
- **Prefix cache.** Pages stay copy-on-write. A prefix hit carries the cache's format and centre with it, and a
  test checks that a warm int8c hit gives the same tokens as a cold int8c run.
- **Sliding-window page freeing (AR-07, `NEXUS_KV_SWA_RECLAIM=1`, opt-in).** Layers with a sliding window
  (Gemma 2/3/4, GPT-OSS, Mistral-style models) never look further back than the window, yet their pages were kept.
  With the switch on, each such cache frees whole pages older than `window + 64` tokens (`SWA_RECLAIM_MARGIN`)
  before a step appends. The kernels then see only the live pages with the length shifted by the freed tokens; the
  attended keys, values and arithmetic are the same, so results are bit-identical. Global layers, MLA caches and
  KV-shared readers are unchanged. Works with every page format (`f32`, `f16`, `int8c`).
- **K8V5 (BSL-16).** Each head's row (keys minus the int8c centre, values as they are) is turned by a normalized
  Walsh-Hadamard transform. The transform is orthogonal and its own inverse, so it only spreads an outlier channel
  over the whole head before quantizing. Keys are then stored as Q8_0 blocks (32 int8 codes, one f16 scale
  `amax / 127`: 34 bytes per 32 values). Values are stored as Q5_1 blocks (32 five-bit codes, f16 step
  `(max - min) / 31` and f16 minimum: 24 bytes per 32 values). Reading decodes a head, applies the same transform
  again and adds the centre back. Page 0 stays exact `f32` as in int8c.
  - **Why keys are centred too.** Basalt rotates raw keys. On Qwen2.5 (which has a key bias) that was worse than
    int8c: the rotation spreads the bias channel over every channel, so every quantization step gets coarse
    (Qwen2.5-0.5B: mean KL 0.011 uncentred vs 0.0016 centred).
  - **Which layers.** The rotation needs a power-of-two head size of at least 32. Other layers (for example head
    size 48 or 16) get `f16` pages, and so do MLA latents (one row is key and value, see below).
  - **Overflow.** A row whose block scale or minimum does not fit f16, or that has a non-finite value, widens that
    page to `f32` (earlier rows decoded once) instead of storing infinities.
  - **On disk (NXDB-81).** Like int8c, a k8v5 prefix is kept by the [prefix disk store](./prefix-disk-cache.md) as its
    own codes and scales, because quantizing decoded rows again would not rebuild the same pages. A prefix with a
    widened page is not written.
  - **Fast read (rotated space).** Undoing the rotation for every cached row cost 150-260 ns per head and made
    decoding 0.75x of `f32` on LCB. The decode kernel now works in the rotated space instead: it reads each row as
    `k_r = H (k - c)` / `v_r = H v` (K8V5 rows need no transform at all; page 0 and widened pages are turned when
    read), turns the query once (`H q`), runs the unchanged `f32` kernel and turns each output head back once.
    This is exact maths because `q . k = (H q) . k_r + q . c` and the `q . c` term is the same for every key of one
    query (softmax ignores it), and `sum p v = H sum p v_r`. It differs from the row-by-row read only by float
    rounding, so it is used only without soft-cap and attention sinks (those see the shift); with them, the
    row-by-row read runs and stays bit-identical to rebuilt pages.
- **Latent caches (BML-6, DeepSeek-V2/V3 and GLM style MLA).** An MLA layer caches one row per token: the compressed
  latent (512 values) and one shared rotary key (64 values). That row is both key and value.
  - **Stored once, in every format.** The cache used to keep two copies of the row (a "key" and a "value" page).
    Now there is one, so the default `f32` cache takes half the memory. The numbers read back are the same.
  - **`f16`** stores the row as halves. **`int8c`** stores one byte per value and one `f32` scale per token and 64
    values (`mla_group`: the largest group dividing both parts, so nine scales per token and none shared by the latent
    and the rotary key). Page 0 stays exact and its mean row is the centre, as for ordinary keys. **`k8v5`** needs
    separate keys and values, so MLA layers use `f16` instead.
  - **Read page by page.** `mla_attend_heads_compressed` decodes one page (16 rows, 36 KiB) at a time and uses it for
    every head of the thread, once for the scores and once for the weighted sum. The whole history is never rebuilt as
    `f32`. The arithmetic and its order are those of the plain kernel, so the result has the same bits as the plain
    kernel on decoded pages (tested).

### Query-aware page selection (SWP-R6)

Opt-in: `NEXUS_KV_PAGE_SELECT=<percent>`. The idea is Quest's (Tang et al. 2024, arXiv 2406.10774); the code is our own
(`crates/nexus-runtime/src/kv_page_select.rs`). Every full page of 16 tokens keeps the smallest and largest value of
its keys per dimension. For the current token, these give an upper limit for how well any key in the page can match.
Each head then reads only the pages with the highest limits. The first page, the two newest pages and the part-filled
page are always read. Below 512 cached tokens nothing is skipped.

This changes answers now and then, so it is off by default. Twelve planted questions over a 2,000-token prompt, cloud,
4 vCPU, 2026-12-26 ([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)):

| Model | Pages read | Time per token | Right | Same text as all pages |
|---|---|---|---|---|
| Qwen2.5-0.5B Q8_0 | 100% | 48.9 ms | 8 / 12 | - |
| | 50% | 56.6 ms | 8 / 12 | 12 / 12 |
| | 25% | 42.5 ms | 8 / 12 | 11 / 12 |
| | 10% | 34.6 ms | 7 / 12 | 9 / 12 |
| Qwen2.5-Coder-1.5B Q8_0 | 100% | 102.4 ms | 12 / 12 | - |
| | 50% | 77.8 ms | 12 / 12 | 12 / 12 |
| | 25% | 84.0 ms | 12 / 12 | 12 / 12 |
| | 10% | 91.2 ms | 12 / 12 | 12 / 12 |

At 25% the answers agree in 23 of 24 cases (95.8%, the goal was 95%) and decoding is 1.15 to 1.22 times faster. The
sample is small and the times on this shared machine vary by some 10 to 20%, which is why 10% looks slower than 50% on
the second model. The page limits add one eighth to an `f32` cache. It works on `f32` pages of ordinary attention; other
page formats and MLA models read all pages.

## 3. How it is secure

Threat model: no new trust boundary. Values come from the model's own projections in the same process, and the
format is never written to disk or parsed from outside.

| Control | Threat | Reference |
|---|---|---|
| Default stays exact `f32`; compression only by explicit opt-in | silent answer changes | NIST CM-6, CISA Secure by Design (secure defaults) |
| f16 pages widen to `f32` instead of overflowing to infinity | NaN/inf propagation, wrong answers | CWE-681, CWE-190 |
| Non-finite inputs give a zero scale and zero codes; a non-finite centre is not used | NaN poisoning, panics | CWE-20, CWE-754 |
| k8v5: a block that f16 cannot hold widens the page to `f32`; encoding goes to scratch first, so a refused row never leaves half-written codes; pages are checked for the head layout the rotation was made for before attention reads them | wrong answers from overflowed scales or a mismatched layout | CWE-681, CWE-682, CWE-125 |
| All indexing is slice-bounds-checked; the only `unsafe` is the F16C conversion, run after CPU detection on equal-length slices with bounded 8-wide loads | out-of-bounds reads or writes, illegal instructions | CWE-125, CWE-787, CWE-758 |
| AR-07: a step that needs a freed token (rewind deeper than the 64-token margin, or a global read of a freed cache) is refused with an error; appends below the freed pages are refused; freed caches are never offered to the prefix cache or linger store | attending over missing history, wrong answers after rewind | CWE-125, NIST SI-10 |
| Unknown `NEXUS_KV_DTYPE` falls back to `f32` with a fixed warning that does not echo the value | log injection | CWE-117 |
| BML-6: a non-finite MLA row is refused by the compressed formats (int8 codes would turn it into zeros and hide the overflow the `f32` path reports); the kernel checks head, page, group, centre and output sizes before any read; a disk prefix whose two copies of a latent row differ is refused | hidden overflow, out-of-bounds reads, tampered prefix files | CWE-754, CWE-125, NIST SI-7 |
| Copy-on-write kept for shared pages | one session's tokens leaking into another's | CWE-200 |

## 4. How to use it

```bash
NEXUS_KV_DTYPE=f16   nexus-runtime run model.nexus --prompt "..." --json   # kv_cache_bytes halves
NEXUS_KV_DTYPE=int8c nexus-runtime serve ...                               # every new session uses int8c
NEXUS_KV_DTYPE=k8v5  nexus-runtime serve ...                               # BSL-16, smallest, lossy
```

Sliding-window models (AR-07, opt-in, combine with any page format):

```bash
NEXUS_KV_SWA_RECLAIM=1 nexus-runtime run gemma-4-E2B-it-Q4_0.gguf --prompt "..." --json   # kv_cache_bytes drops
```

From Rust: `engine.set_swa_reclaim(true)` (new sessions); `KvLayerCache::reclaimed_tokens()` shows what was freed.

From Rust: `engine.set_kv_store(nexus_runtime::kv_store::KvStore::F16)`. This affects sessions created afterwards.
`GenSession::kv_stored_bytes()` reports the real stored bytes.

**When to use which:**
- `f16` is the safe choice when memory is tight.
- `int8c` suits long contexts where memory decides whether the request fits at all.
- Keep `f32` when bit-exact reproducibility matters.

### MLA measurements (BML-6, cloud 4 vCPU, 2026-12-22)

Bytes per token of DeepSeek-V2-Lite geometry (27 layers, 512 + 64 values), full pages after page 0:

| Format | Per layer | Whole model | 32K tokens |
|---|---|---|---|
| `f32` before BML-6 (two copies) | 4,608 | 124,416 | 3.80 GiB |
| `f32` (default) | 2,304 | 62,208 | 1.90 GiB |
| `f16` | 1,152 | 31,104 | 0.95 GiB |
| `int8c` | 612 | 16,524 | 0.50 GiB |

Real model, DeepSeek-Coder-V2-Lite-Instruct Q4_K_M (`examples/bsl16_kv_fidelity.rs`): prefill, then 128 teacher-forced
steps compared with `f32`. KL in nats; the difference column is the largest single logit difference over the logit range.

| Text, prefix | Format | KV bytes | KL mean / p99 | Same top token | Largest logit difference | Time per step |
|---|---|---|---|---|---|---|
| code, 2,048 | `f32` | 135.4 MB | 0 | 100% | 0 | 317 ms |
| code, 2,048 | `f16` | 67.7 MB (50%) | 0.0005 / 0.006 | 100% | 5.5% | 319-355 ms |
| code, 2,048 | `int8c` | 36.7 MB (27.1%) | 0.0022 / 0.044 | 99.2% | 6.4% | 317 ms |
| prose, 1,024 | `f32` | 71.7 MB | 0 | 100% | 0 | 295 ms |
| prose, 1,024 | `f16` | 35.8 MB (50%) | 0.0003 / 0.002 | 98.4% | 2.7% | 232-267 ms |
| prose, 1,024 | `int8c` | 19.8 MB (27.6%) | 0.0039 / 0.064 | 97.7% | 5.6% | 267 ms |

Whole-model speed is unchanged within noise (two runs of the same `f16` format differed by 11-15%): the experts, not
the cache reads, dominate at these lengths.

Layout choice, same model (code text, 512-token prefix, 96 forced steps):

| int8 layout | KL mean / p99 | top-1 | Largest logit difference / range |
|---|---|---|---|
| **centred, scale per 64 values (built)** | 0.0018 / 0.024 | 97.9% | 4.4% |
| not centred, scale per 64 values | 0.0046 / 0.031 | 95.8% | 5.8% |
| centred, one scale per token | 0.0064 / 0.061 | 95.8% | 7.4% |
| not centred, one scale per token | 0.0189 / 0.119 | 97.9% | 12.1% |

Attention kernel alone (16 heads, one thread, best of 7, three repeats, `mla_kernel_speed`): `int8c` took 0.77-0.97x
of the `f32` time at 256-4,096 tokens and 0.44-0.79x at 16,384 tokens, because each page is decoded once for all heads
and stays in the CPU cache.

### K8V5 measurements (BSL-16, cloud 4 vCPU, 2026-12-13)

Fidelity (`examples/bsl16_kv_fidelity.rs`): 1,024-token prefix, then 128 teacher-forced steps, next-token
distribution compared with `f32` (mean / p99 KL in nats, top-1 agreement). Final build:

| Model, text | int8c memory, KL mean / p99, top-1 | k8v5 memory, KL mean / p99, top-1 |
|---|---|---|
| Qwen2.5-0.5B Q8_0, code | 27.6%, 0.0031 / 0.027, 94.5% | 23.7%, 0.0015 / 0.0093, 97.7% |
| Qwen2.5-0.5B Q8_0, prose | 27.6%, 0.0032 / 0.025, 98.4% | 23.7%, 0.0012 / 0.0070, 100% |
| Qwen2.5-Coder-1.5B Q8_0, code | 26.8%, 0.00013 / 0.00086, 100% | 23.7%, 0.00039 / 0.0021, 99.2% |

LiveCodeBench v6 smoke set (20 easy problems), Qwen2.5-Coder-1.5B Q8_0, temperature 0, 768 tokens, native serve:

| Format | pass@1 | Same completions as `f32` | Speed vs `f32` (tokens per second, 95% CI) |
|---|---|---|---|
| `int8c` | 30.0% (same 6 problems) | 20 / 20 | 1.01x (0.99-1.04) |
| `k8v5` | 30.0% (same 6 problems) | 17 / 20 | 0.97x (0.92-1.02) |
| `k8v5`, row-by-row read (first build) | 30.0% | 19 / 20 | 0.75x (0.72-0.79) |

So on this box k8v5 keeps the score, holds 12-14% less than int8c, beats int8c on fidelity for Qwen2.5-0.5B (head
size 64) and trails it slightly on Coder-1.5B (head size 128). Without the key centre, Qwen2.5-0.5B code was KL
0.011 / p99 0.145 (worse than int8c), which is why keys are centred. The long-context question (4K+, where KV size
and read speed matter most) is PC check BSL-PC-6.

## 5. Dependencies

No new crates. f16 conversion uses `nexus_ollama::quant::{f32_to_f16, f16_to_f32}` (round to nearest even, already in
the workspace) for writing. Reads use F16C (`core::arch`, runtime-detected) or a branch-free scalar decoder; both
are exact, so the values equal `f16_to_f32`.

## 6. Limitations and known risks

- **Speed.** Measured on long prompts (1.1-1.4K tokens, 48 new tokens, prefill included), run 205242Z:
  - Qwen2.5-0.5B: 0.94-0.97x (f16) and 0.90-0.92x (int8c) of the `f32` speed.
  - SmolLM2-135M: 0.93x (f16) and 0.88-0.91x (int8c).
  - What is left is mostly prompt processing: decoding the rows costs about 8% more prefill time than reading `f32`
    (split probe 205013Z); decode per token is at `f32` speed.
  - History: the in-place kernel first ran at 0.79-1.03x (080252Z). When the `f32` path became multi-threaded (LAT-1)
    the single-threaded compressed path fell to 0.47-0.74x (201205Z); the head split, block decode and F16C brought
    it back. A scalar-to-F16C swap alone measured as noise (203327Z) until the block decode removed the other costs.
- **AR-07 limits.** Saves memory only past `window + 64` tokens (Gemma 4 E2B: 41% of KV at 1,443 tokens; the
  share grows with context, toward the sliding layers' 2/3 of KV). Rewinds deeper than 64 tokens (prompt edits,
  compaction, checkpoint restores far back) fail with an error, and a freed session is not shared through the
  prefix cache. That is why it is opt-in.
- **int8c drifts on short prompts.** Only page 0 is exact, and its 16-token mean is a rough centre at the start.
  Greedy tokens matched on 3 of 8 short-prompt runs and on 4 of 4 long-prompt runs.
- **MLA `int8c` is lossy and opt-in (BML-6).** It was measured on one real model with teacher-forced text, not with a
  long-context needle test or LiveCodeBench; those need the PC (this model runs at a few tokens per second on the
  cloud machine). Use `f16` when answers must stay as close as possible.
- **k8v5 is lossy and opt-in only (BSL-16).** It changed 3 of 20 LCB completions (score unchanged) and trails int8c
  on fidelity for head size 128. Its one-token decode read (rotated space) and the paths that rebuild whole pages
  (for example batched steps) round differently, so a k8v5 run is not bit-reproducible between those paths.
  Never a default; judge it per model with `examples/bsl16_kv_fidelity.rs` and LCB `compare`.
- **Quality is not fully tested.** The token checks are greedy agreement with `f32`, not a task-quality benchmark.
  Run a task check before making `int8c` a default anywhere.
- **Accounting.** `kv_cache_bytes` / `memory_bytes` now report stored bytes for compressed formats, including the
  tail-page slack. For `f32` they report tokens times stride, as before.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `NEXUS_KV_DTYPE not one of f32|f16|int8c|k8v5; using f32` | typo in the value | use one of the four names |
| k8v5 reports the same bytes as f16 | every layer's head size is not a power of two of at least 32, or the model uses MLA | expected fallback; use `int8c` for those models |
| int8c answers differ for short prompts | centre from 16 tokens only | use `f16`, or accept the drift |
| compressed KV about 5-12% slower than `f32` on long prompts | rows are decoded during prompt processing | expected cost of 50% / 28% memory; use `f32` if speed matters more |
| `non-finite MLA latent` | the model produced NaN or infinity (damaged weights or an overflow) | check the model file; `f32` reports the same problem as a non-finite score |
| f16 slower than int8c on a CPU without F16C | scalar half decode | use `int8c` |
| `sliding-window KV before token N was freed (NEXUS_KV_SWA_RECLAIM=1); this step needs it` | a rewind or restore reached older than window + 64 tokens | turn `NEXUS_KV_SWA_RECLAIM` off for workloads that rewind far |
| prefix cache never hits with reclaim on | freed caches are not shared on purpose | expected; reclaim trades prefix reuse for memory |

## 8. Test evidence
- BML-6: `crates/nexus-runtime/tests/mla_kv_compressed.rs` (kernel bit-identical to the plain one on decoded pages,
  hostile shapes refused, closeness and bytes on synthetic DeepSeek-V2/V3, batched = token by token and rollback under
  every format) and `latent_rows_round_trip_through_the_disk_layout` in `engine.rs`; real DeepSeek-Coder-V2-Lite:
  [2026-12-22_103701Z_runtime-bml_afa8463](../../HistoryTest/runs/2026-12-22_103701Z_runtime-bml_afa8463/RUN.md).
- BSL-16 (k8v5): unit tests `kv_store::tests` (`fast_hadamard_matches_reference_bits`, `hadamard_is_its_own_inverse`,
  `k8v5_layout_sizes_and_error_bound`, `k8v5_unsupported_heads_fall_back_and_bad_rows_widen`) and `kv_attention::tests`
  (`k8v5_bit_identical_to_rebuilt_pages`, `k8v5_centred_with_f32_first_page_matches_rebuilt_pages`); fidelity and
  LCB runs: [HistoryTest/runs/2026-12-13_201735Z_basalt-wave5_5d59a55](../../HistoryTest/runs/2026-12-13_201735Z_basalt-wave5_5d59a55/RUN.md).
- AR-07: `crates/nexus-runtime/tests/swa_reclaim.rs` (270 positions of logits bit-identical on synthetic Gemma 2,
  bytes shrink, deep rewind and global read refused) and the regression suites with reclaim on:
  [2026-12-06_212659Z_ar07-swa-reclaim_c845322](../../HistoryTest/runs/2026-12-06_212659Z_ar07-swa-reclaim_c845322/RUN.md).
  Real Gemma 4 E2B: [2026-12-06_213732Z_ar07-swa-reclaim_248e015](../../HistoryTest/runs/2026-12-06_213732Z_ar07-swa-reclaim_248e015/RUN.md),
  same 32 greedy tokens, KV 54.3 MB to 32.3 MB, time 0.98x (`scripts/real/ar07_swa_reclaim_real.py`); 212944Z is
  invalid (its token check read a missing field).

- `kv_store::tests` (3 unit tests):
  - format names;
  - f16 round trip and overflow widening;
  - int8c error bound and non-finite input.
- `kv_attention::tests` (2 unit tests): bit-identical to the rebuilt-page kernel for f32/f16/int8c at 1-40 tokens
  with window, soft-cap, scale and sinks; bad shapes refused.
- `compressed_kv_pages_shrink_memory_and_keep_generating` in `crates/nexus-runtime/tests/runtime_integration.rs`:
  - f16 bytes are exactly half;
  - f16 keeps the greedy tokens;
  - int8c is below f16;
  - an int8c prefix-cache hit gives the same tokens as a cold run.
- `tests/real/runtime/test_kv_store_real.py` on real checkpoints. Gates were fixed before the first run.
  - [2026-12-06_205242Z_runtime-kv-store_fee0ae5](../../HistoryTest/runs/2026-12-06_205242Z_runtime-kv-store_fee0ae5/RUN.md): head split + block decode + F16C, 6 of 6 pass, speeds above.
  - [2026-12-06_205013Z_runtime-kv-store_fee0ae5](../../HistoryTest/runs/2026-12-06_205013Z_runtime-kv-store_fee0ae5/RUN.md) and [204523Z (a4cc9c5)](../../HistoryTest/runs/2026-12-06_204523Z_runtime-kv-store_a4cc9c5/RUN.md): prefill vs decode split with and without F16C (`scripts/real/kv_prefill_decode_split.py`).
  - [2026-12-06_203651Z_runtime-kv-store_dc3e93e](../../HistoryTest/runs/2026-12-06_203651Z_runtime-kv-store_dc3e93e/RUN.md): split probe that found the gap was mostly prefill.
  - [2026-12-06_202702Z_runtime-kv-store_ddcdbd1](../../HistoryTest/runs/2026-12-06_202702Z_runtime-kv-store_ddcdbd1/RUN.md): head split only, 0.61-0.89x; [202108Z](../../HistoryTest/runs/2026-12-06_202108Z_runtime-kv-store_ddcdbd1/RUN.md) is invalid (stale binary).
  - [2026-12-06_201205Z_runtime-kv-store_cbbbe93](../../HistoryTest/runs/2026-12-06_201205Z_runtime-kv-store_cbbbe93/RUN.md): found the regression after LAT-1 (0.47-0.74x).
  - [2026-12-06_080252Z_runtime-kv-store_65a90e3](../../HistoryTest/runs/2026-12-06_080252Z_runtime-kv-store_65a90e3/RUN.md): in-place kernel with vectorised int8 reads, 6 of 6 pass.
  - [2026-12-06_075247Z_runtime-kv-store_4dcae6f](../../HistoryTest/runs/2026-12-06_075247Z_runtime-kv-store_4dcae6f/RUN.md): in-place kernel, first version (int8 reads not yet vectorised), 6 of 6 pass.
  - 2026-12-06_075226Z_runtime-kv-store_4dcae6f: marked invalid (models not found, everything skipped).
  - [2026-12-06_072854Z_runtime-kv-store_7935d4a](../../HistoryTest/runs/2026-12-06_072854Z_runtime-kv-store_7935d4a/RUN.md): final build, 6 of 6 tests pass.
  - [2026-12-06_071323Z_runtime-kv-store_6699f5f](../../HistoryTest/runs/2026-12-06_071323Z_runtime-kv-store_6699f5f/RUN.md): the earlier build before table reads (same tokens, slower f16).
- Lab origin: [2026-12-06_064725Z_arena-idea-lab_bc4458e](../../HistoryTest/runs/2026-12-06_064725Z_arena-idea-lab_bc4458e/RUN.md) (L5).
