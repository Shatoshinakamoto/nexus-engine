# Latency fast paths: spinning worker pool, parallel exact attention, top-k sampler, BPE merge (`LAT-1`..`LAT-6`)

## 1. Overview

A latency audit of the native runtime (2026-12-06, [latency plan](../roadmap/LATENCY-PLAN.md)) found that on small
and mid-size models a large part of every token was spent outside the matrix kernels:

* every parallel dispatch (each big matvec, and at long context each attention step) waited **47 to 97 µs** for
  parked worker threads to wake up, about 120 to 200 times per token;
* attention ran on **one core** and, in batched prefill, was about half of all prefill time;
* with temperature above zero the sampler **sorted the whole vocabulary** (150k entries on Qwen) every token;
* batched K and V projections in prefill never used more than one thread;
* the BPE merge loop re-looked-up and copied both strings of **every** pair after **every** merge.

This feature removes those costs. **Every change is exact**: the same arithmetic runs in the same order, so token
outputs are identical to the previous build (checked on real models, see section 8).

| Id | Change | Where | Switch |
|---|---|---|---|
| `LAT-1` | Attention split by query head over the worker pool for long spans | `engine.rs` `attn_attend` | `NEXUS_PARALLEL_ATTENTION=0` turns it off |
| `LAT-2` | Top-k by `select_nth_unstable_by`, then sort only the k winners | `sampler.rs` | none needed (identical order by construction) |
| `LAT-3` | Exact AVX2 attention: no per-token divisions, four keys per step, register-blocked value sum | `nexus-ternary-kernels/src/attention_fast.rs` | `NEXUS_CPU_KERNELS=classic` uses the old loop |
| `LAT-4` | Batched projections count the whole batch as work, so K/V shard during prefill | `engine.rs` `linear_batch`, `matvec_tensor_batch` | none (row split only) |
| `LAT-5` | Spinning worker pool; the calling thread takes tasks too | `spin_pool.rs`, `matvec_pool.rs` | `NEXUS_MATVEC_POOL=spin` (default) `\|rayon\|off`; `NEXUS_POOL_SPIN_US` |
| `LAT-6` | BPE merge keeps pair ranks and refreshes only the two neighbours of a merge | `tokenizer.rs` `bpe_merge_symbols` | none |
| `LAT-21` | With the spin pool, matvecs from 32 Ki elements are row-sharded (was 512 Ki); when the pool is busy, such small matvecs run inline instead of waking rayon | `lib.rs` `matvec_parallel_min_elems`, `matvec_pool::run_shards_prefer_inline` | `NEXUS_MATVEC_PARALLEL_MIN_ELEMS` |
| `LAT-22` | Attention head split from `1<<14` work (was `1<<18`) | `engine.rs` `attn_parallel_min_work` | `NEXUS_ATTN_PARALLEL_MIN_WORK` |
| `LAT-9` (MLA part) | DeepSeek MLA attention heads on the persistent pool instead of a new OS thread per head range for every layer of every token; synthetic DeepSeek-V2 at 512 context: 70-126 to 62-91 us per token, same logits; real DeepSeek-V2-Lite Q4_0 decode 3.23 to 3.98 tok/s (+23 %, cloud) | `engine.rs` `mla_attend_token` | `NEXUS_MLA_POOL=0` |
| `LAT-11` | Batched prefill appends every item's K/V first (recording the cache length each item saw), then attends all items at once over the pool in (KV head group, strided items) shards; bit-identical, attention kernel time -25 % on a 1,578-token SmolLM2 prefill and -12 % on Qwen2.5 0.5B (cloud, 4 vCPU) | `engine.rs` `attn_attend_items`, `prefill_attention_all_items` | `NEXUS_PREFILL_ATTN_ITEMS=0`, `NEXUS_PREFILL_ATTN_ITEMS_MIN_WORK` |
| `NX-15` (arena) | Shared-prefix attention tiles: in the all-items path, items whose caches hold the same pages (one sequence's prompt tokens, or several requests continuing one cached system prompt) are grouped; the shared pages are read in 64-token tiles that every item and head of the group uses before the next tile, then each item reads its own tail. Per item the same arithmetic and token order, so bit-identical. Measured: prompt processing 2-6% faster (Qwen2.5-0.5B / SmolLM2-135M, ~1.8K tokens), an 8-request shared-prompt batch about 7% faster (noisy); kernel lab 1.4-1.5x at 1.4K, 2.1-2.2x at 4K tokens | `nexus-ternary-kernels` `ops.rs` `gqa_attention_multi_shared`, `attention_fast.rs` `weighted_values_accumulate`; `engine.rs` `attn_attend_items` | `NEXUS_ATTN_SHARED_TILES=0` |
| `LAT-D1` | Desktop chat: a finished message re-renders only when its own turn changes (`React.memo` with a turn comparator), so streamed tokens no longer re-render and re-parse the Markdown of every earlier message; 50-turn chat: script time per reply 159 to 40 ms | `claude-ui/src/views/Chat.tsx` `MemoMessage` | none (same output) |
| `LC-64` | Desktop chat: streamed reply text updates the store at once but re-renders views at most once per 16 ms frame (`setStateDeferred`); any ordinary update delivers it immediately. Fast stream (5 ms pieces), 50-turn chat: script per reply about -30 %, layout about -40 % | `claude-ui/src/lib/store.ts` `setStateDeferred`, `claude-ui/src/lib/chat.ts` | none (same text; up to 16 ms later on screen) |
| `LC-43` | Desktop chat: when Chat shows a model the proxy serves, the window asks the proxy once per model per app run to load it (`modelWarm`, Ollama-style `/api/generate` without a prompt), so the first message does not wait for the load. Biggest on K-quant models, which are transcoded at load: 8.5-10.1 s to about 3 s to first token through the proxy | `claude-ui/src/lib/chat.ts` `warmModel`, `crates/nexus-proxy/src/routes/chat.rs` `load_model_only` | none needed (a failed warm-up only means the first message loads it, as before) |
| `LC-66` | Desktop chat: finished messages get `content-visibility: auto` (with a remembered height), so off-screen ones skip layout and paint; 200-turn chat, fast stream: main-thread time per reply about -37 %. Browsers without the property ignore it | `claude-ui/src/styles/app.css` `.msg:not(:last-child)` | none (same DOM, same text) |
| `LC-29` | Ternary (2-bit grouped) matvec, the kernel behind every `Ternary2BitGrouped` tensor (compile policies `ternary-hybrid` and `ternary-all`): the AVX2 loop decodes 16 weights from one 4-byte load and one broadcast instead of two byte loads and a broadcast per 8. The add/sub order is unchanged, so outputs are bit-identical; 1.24x on Qwen-0.5B FFN shapes (cloud) | `crates/nexus-ternary-kernels/src/simd.rs` `matmul_grouped_ternary_avx2`, lab `examples/ternary_kernel_lab.rs` | none (same bits; unit test `grouped_avx2_16_wide_matches_scalar_bits`) |
| `LAT-15` | ARM (aarch64): NEON twin of the exact attention path (scores four tokens per step, values in 4-wide registers, separate multiply and add as in `dot_f32_neon`), bit-identical to the scalar path under emulation. Opt-in with `NEXUS_NEON_ATTENTION=1` until timed on ARM hardware | `crates/nexus-ternary-kernels/src/attention_fast.rs` `scores_neon`, `weighted_values_neon` | `NEXUS_NEON_ATTENTION` unset or `NEXUS_CPU_KERNELS=classic` |
| `LC-40` | Runtime server: prompt-prefix cache on for served models (not with batching or `p2p-ai`), so a chat turn reuses the KV of the earlier turns' prompt; 5-turn chat, Qwen2.5 0.5B: first token of turns 2-5 7.4-9.0 s to 0.44-0.56 s | `crates/nexus-runtime/src/server.rs`, `engine.rs` `server_prefix_cache_default` | `NEXUS_PREFIX_CACHE=0` (same tokens either way) |
| `LAT-8` (opt-in) | q/k/v and gate/up projections in one pool dispatch each | `engine.rs` `matvec_tensor_group`, `linear_group` | `NEXUS_GROUP_PROJECTIONS=1` |
| `LAT-A1`, `LAT-A2` | Prompt tokens whose logits are thrown away skip the final norm and LM head (`forward_token_no_logits`, `forward_chain_opt`); prefill computes logits only for the chunk that ends the prompt | `engine.rs` | none (exact) |
| `LAT-A3` | RoPE (sin, cos) table per position kept in a 4-entry per-thread cache, so q and k of every layer reuse it | `nexus-ternary-kernels/src/ops.rs` `rope_apply` | none (exact) |
| `LAT-A8` | Spin-pool atomics on separate 128-byte cache lines (spinners no longer lose their line on every task claim) | `spin_pool.rs` | none (layout only) |
| `LAT-A9` | Batched-prefill RAM decision and `NEXUS_EXPERT_PREFETCH` read once instead of per token / per layer | `engine.rs` | none |
| `BML-13` | The experts of a prompt block use every core again (from `LAT-5` until 2026-12-26 they ran on one, see section 6), and the length of a prompt decides how many tokens go through the model in one pass ([how prompts are read](prompt-blocks.md)) | `matvec_pool.rs` `run_claimed`, `prompt_blocks.rs` | `NEXUS_BATCHED_FORWARD=0`, `NEXUS_PREFILL_SUBCHUNK` |
| `BML-14` | DeepSeek MLA attention for all tokens of a block in one step per layer, with vector instructions and the key and value weights left packed; bit-identical. DeepSeek-V2-Lite, cloud, 4 vCPU: first token after 949 tokens 116.7 to 71.7 s, writing after them 4.02 to 4.86 tok/s; with the `int16` kernels 53.7 to 34.7 s and 4.63 to 7.13 tok/s | `latent_attention.rs`, `nexus-ternary-kernels` `ordered_product.rs` | `NEXUS_MLA_BLOCK=0` |
| `LAT-A12` | Two row shards per matvec thread, so the pool balances uneven cores | `engine.rs` `matvec_sharded`, `lib.rs` | `NEXUS_MATVEC_SHARDS_PER_THREAD` (default 2; 1 = old split) |
| `LAT-B7`, `LAT-P2` | `TCP_NODELAY` on the runtime, proxy and router9 listeners | `server.rs`, `nexus-proxy`, `nexus-router9` | none (same bytes) |

The `LAT-A*`/`B*`/`P*` rows come from the source-wide [ideas list](../roadmap/LATENCY-IDEAS.md), which also holds
their PC measurements.

## 2. How it works

```mermaid
flowchart LR
  T[decode / prefill step] --> M[matvec_tensor / linear_batch]
  T --> A[attn_attend]
  M --> R[matvec_pool::run_shards]
  A -- span x width >= 2^18 --> R
  A -- short span --> K1[one-thread kernel]
  R --> S{NEXUS_MATVEC_POOL}
  S -- spin, free --> SP[spin_pool::dispatch: caller + 3 spinning workers]
  S -- spin, busy or nested --> RY[rayon pool]
  S -- rayon --> RY
  S -- off --> ST[scoped threads]
  SP --> K2[gqa_attention_step_paged_heads per head range]
  K2 --> AF{AVX2 and mode != classic}
  AF -- yes --> FAST[attention_fast.rs]
  AF -- no --> OLD[scalar loop in ops.rs]
```

* **Spinning pool (`LAT-5`).** One job at a time. The caller stores a pointer to its closure in a shared slot, bumps a
  generation counter and runs tasks itself; workers that see the new generation claim task indices from an atomic
  counter. Idle workers spin for `NEXUS_POOL_SPIN_US` (default 2,000 µs) after their last job, then park on a
  condition variable (zero CPU). A second caller (a second server request at the same moment) or a nested call from
  inside a task does not wait: it uses the rayon pool, as before. Measured dispatch: **2 to 3 µs** instead of 47 to
  97 µs.
* **Attention by head (`LAT-1`).** `gqa_attention_step_paged_heads` computes a contiguous range of query heads into
  its own slice of the output; the runtime splits the heads over the pool when the attended span times the query
  width is at least 2^18 (about 300 tokens on a 14-head, 64-wide model).
* **Exact AVX2 attention (`LAT-3`).** Rows are walked page by page (the old loop did two integer divisions per token
  and head). Four keys are scored per step, each with its own accumulator and exactly `dot_f32_avx2`'s order
  (8-wide multiply, then add, same horizontal sum and tail). Values are summed into up to four registers per column
  block in token order. No fused multiply-add is used, so every bit matches.
* **Sampler (`LAT-2`).** The candidate comparator (probability descending, token id ascending) is a strict total
  order, so the k selected by `select_nth_unstable_by` and then sorted are exactly the first k of a full sort.
* **BPE (`LAT-6`).** `ranks[i]` holds the rank of pair `(symbols[i], symbols[i+1])`. After a merge at `idx` only
  `ranks[idx-1]` and `ranks[idx]` are recomputed. The choice rule (lowest rank, leftmost on ties, `usize::MAX` means
  no merge) is unchanged.
  Since 2026-12-13 (BSL-OSUB) every wait spins for `NEXUS_POOL_YIELD_US` (50 µs), then yields its core on each
  check (`NEXUS_POOL_YIELD`, default `all`), so runtimes sharing cores no longer starve the thread being waited for
  (two runtimes on 4 vCPU: 19 -> 37 tok/s in total). Beside other busy programs NEXUS now leaves them the CPU it
  used to spin on, so its own decode is slower there (11-13 -> 7 tok/s; rayon 5). `NEXUS_POOL_YIELD=0` restores the
  pure spin. See the [Basalt plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md#9-build-status).

## 3. How it is secure

Threat model: these are in-process performance paths; the inputs are model tensors already validated by the loaders
and token ids already range-checked. The risks are memory safety in the new `unsafe` code, data races, unbounded CPU
use and denial of service through hangs.

| Control | Standard |
|---|---|
| The spin pool's only `unsafe` is a lifetime-erased pointer to the caller's job. A worker announces `busy` before reading the pointer; the caller clears the pointer and waits for `busy == 0` before returning (sequentially consistent order), so the job never outlives its stack frame. Tested with 2,000 back-to-back jobs, parked workers, panicking tasks, nested calls and four concurrent callers. | CWE-416, CWE-362 |
| Panics in tasks are caught; the done counter always advances, so the caller never waits forever. | CWE-248, CWE-835 |
| Spinning is bounded (`NEXUS_POOL_SPIN_US` clamped to 0..20,000 µs), then workers park; worker count bounded by `MATVEC_MAX_THREADS`. | CWE-400, NIST SC-5 |
| AVX2 code runs only after a runtime CPU feature check; every row it reads is a checked slice of the validated pages. | CWE-125, CWE-787, CWE-758 |
| The head-range kernel validates the range and the output length before any access. | CWE-125, CWE-20 |
| Head ranges and K/V shards write disjoint output slices (`split_at_mut`). | CWE-362 |
| Defaults change no output; every switch only selects between exact paths. | NIST SA-11 |
| `forward_token_no_logits` runs the same validation as `forward_token` (token id, position, RoPE limit, state shape) before any weight is read. | CWE-20, CWE-125 |
| The RoPE cache is per thread (no sharing, no locks), bounded to 4 entries, and keyed by the position and the bit patterns of every spec scalar and factor, so a changed spec can never reuse a stale table. | CWE-362, CWE-400 |
| `NEXUS_MATVEC_SHARDS_PER_THREAD` is clamped to 1..8; shards still write disjoint output rows. | CWE-400, CWE-362 |

Writing code against these references does not by itself make the system compliant with them; formal compliance
needs an assessment.

## 4. How to use it

Nothing to do: the fast paths are on by default. For A/B runs:

```bash
# Old worker pool (rayon), one-thread attention, old attention loop:
NEXUS_MATVEC_POOL=rayon NEXUS_PARALLEL_ATTENTION=0 NEXUS_CPU_KERNELS=classic target/release/nexus-runtime bench MODEL.gguf
# Shorter spin window (less idle CPU after a request, slower first dispatch after a pause):
NEXUS_POOL_SPIN_US=200 target/release/nexus-runtime serve ...
# The measurement harness used for this page (test tooling, one file):
cargo run --release -p nexus-runtime --example latency_lab -- MODEL.gguf 3
LAT_ONLY=pool cargo run --release -p nexus-runtime --example latency_lab          # dispatch cost only
LAT_ONLY=prefill NEXUS_LAYER_PROFILE=1 cargo run --release -p nexus-runtime --example latency_lab -- MODEL.gguf
```

`NEXUS_LAYER_PROFILE=1` now also prints `attention_kernel_s`, the time inside the attention kernel alone.

## 5. Dependencies

No new crates. `std` atomics, `Mutex`, `Condvar` and `core::arch` intrinsics only. `rayon` 1.12.0 stays as the
fallback pool (already in `Cargo.lock` through candle).

## 6. Limitations and known risks

* Spinning workers use CPU for up to 2 ms after each job; on a laptop on battery set `NEXUS_POOL_SPIN_US` lower.
* Only one caller at a time uses the spin pool; concurrent requests on the server fall back to the rayon pool, as
  before this change (not slower than before, but not faster either).
* The exact attention kernel is x86_64 AVX2 only; ARM uses the old loop (NEON path is a backlog item).
* `LAT-5` had a fault that nobody saw for 20 days: a matvec with a single shard went to the `rayon` pool, and that pool was
  built by its first caller. In a mixture-of-experts model this was an expert thread that asked for one thread, so the
  pool had one worker and all expert work of a prompt block waited behind it. DeepSeek-V2-Lite read 289 tokens in 53 s
  instead of 26 s, slower than one token at a time (44 s). Fixed on 2026-12-26 (`BML-13`); the test
  `bml13_pool_under_serial_guard` starts the pool the same way.
* Verified on the cloud box (Linux, 4 vCPU) and, for `LAT-1`..`LAT-6`, on the owner's Windows PC (12-core Ryzen, `LAT-12`: 1.35x to 3.7x, identical tokens). `LAT-21`/`LAT-22` are cloud-verified; a PC run is next.
* `LAT-21` sends more, smaller jobs to the pool; with a busy pool they run on the calling thread (never slower than before this change).
* Verified on the cloud box (Linux, 4 vCPU) and on the owner's Windows PC (Ryzen 9 5900X, `LAT-12`, 2026-12-06):
  identical tokens, spin and park behave the same on Windows.
* `GenSession::current_logits` holds the prompt's logits only once prefill is complete (`LAT-A2`).
* The RoPE cache keeps at most 4 tables of `rope_dim / 2` (sin, cos) pairs per thread (a few KB).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Higher idle CPU right after answers | Lower `NEXUS_POOL_SPIN_US` (for example 200), or `NEXUS_MATVEC_POOL=rayon`. |
| Suspect a numeric difference | Run with `NEXUS_MATVEC_POOL=rayon NEXUS_PARALLEL_ATTENTION=0 NEXUS_CPU_KERNELS=classic` and compare token ids; all paths are meant to be identical. |
| Unknown `NEXUS_MATVEC_POOL` value | A warning is printed once and the default (`spin`) is used. |

## 8. Test evidence
- NX-15 tiles: `ops.rs` tests `multi_shared_is_bit_identical_to_per_query`, `multi_shared_refuses_pages_that_are_not_shared`; `tests/lat11_prefill_attention.rs` `shared_prefix_tiles_are_bit_identical`. Runs [2026-12-07_065105Z_shared-prefix-tiles_c4b598c](../../HistoryTest/runs/2026-12-07_065105Z_shared-prefix-tiles_c4b598c/RUN.md) (lab) and [2026-12-07_070005Z_shared-prefix-tiles_e79f082](../../HistoryTest/runs/2026-12-07_070005Z_shared-prefix-tiles_e79f082/RUN.md) (engine A/B, `scripts/real/shared_tiles_ab.sh`).

| Run | What | Result |
|---|---|---|
| [`2026-12-06_080904Z_runtime-latency_fc5528c`](../../HistoryTest/runs/2026-12-06_080904Z_runtime-latency_fc5528c/RUN.md) | `LAT-12`: base vs main (spin) vs rayon on the owner's Windows PC | identical tokens; SmolLM2 decode 1.5-2.2x, Qwen 0.5B 1.35-1.73x, dispatch 1.5-2.3 µs |
| [`2026-12-06_092000Z_runtime-latency_b986b1f`](../../HistoryTest/runs/2026-12-06_092000Z_runtime-latency_b986b1f/RUN.md) | `LAT-A1`/`A2`/`A3`/`A8`/`A9`/`A12`, `B7`/`P2` vs main, PC; full suites | identical tokens; token-path prefill 1.18x / 1.37x; Qwen long decode +14 %; dispatch 0.95 µs |
| [`2026-12-06_074610Z_runtime-latency_c6d322a`](../../HistoryTest/runs/2026-12-06_074610Z_runtime-latency_c6d322a/RUN.md) | main vs LAT vs LAT + fat LTO, SmolLM2 135M and Qwen2.5 0.5B, cloud | identical tokens; 1.1x to 2.3x (see plan) |
| [`2026-12-06_074617Z_runtime-latency_c6d322a`](../../HistoryTest/runs/2026-12-06_074617Z_runtime-latency_c6d322a/RUN.md) | full runtime + kernels suite | 1,303 passed, 2 known pre-existing failures |
| [`2026-12-06_074531Z_runtime-latency_fc3d187`](../../HistoryTest/runs/2026-12-06_074531Z_runtime-latency_fc3d187/RUN.md) | lib tests on the merged commit | 975 passed |
| [`2026-12-06_080904Z_runtime-latency_fc5528c`](../../HistoryTest/runs/2026-12-06_080904Z_runtime-latency_fc5528c/RUN.md) | Owner's Windows PC: main vs LAT vs LAT with rayon, both models, pool, lib tests | identical tokens; 1.35x to 3.7x; 968 tests passed |
| [`2026-12-06_082000Z_runtime-latency_66397c0`](../../HistoryTest/runs/2026-12-06_082000Z_runtime-latency_66397c0/RUN.md) | Round 2 cloud A/B: thresholds (`LAT-21`/`LAT-22`), grouped projections (`LAT-8`) | SmolLM2 decode 44 to 75 tok/s; grouped no gain; identical tokens |
| [`2026-12-06_092421Z_runtime-latency_2198145`](../../HistoryTest/runs/2026-12-06_092421Z_runtime-latency_2198145/RUN.md) | full runtime + kernels suite with `LAT-23` | 1,313 passed, 2 known pre-existing failures |
| [`2026-12-06_100407Z_runtime-latency_0f03178`](../../HistoryTest/runs/2026-12-06_100407Z_runtime-latency_0f03178/RUN.md) | full suite after merging the PC round and `LAT-23` pacing | 1,428 passed; 2 known old failures + 1 timing-dependent test (fixed, see notes) |
| [`2026-12-06_102936Z_runtime-latency_4c7eaf8`](../../HistoryTest/runs/2026-12-06_102936Z_runtime-latency_4c7eaf8/RUN.md) | the three affected test files x5 | 105 passed, 0 failed |
