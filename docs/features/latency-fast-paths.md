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
| `LAT-8` (opt-in) | q/k/v and gate/up projections in one pool dispatch each | `engine.rs` `matvec_tensor_group`, `linear_group` | `NEXUS_GROUP_PROJECTIONS=1` |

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
* DeepSeek MLA attention (`mla_attend_token`) is not yet split by head (`LAT-9` in the plan).
* Verified on the cloud box (Linux, 4 vCPU) and, for `LAT-1`..`LAT-6`, on the owner's Windows PC (12-core Ryzen, `LAT-12`: 1.35x to 3.7x, identical tokens). `LAT-21`/`LAT-22` are cloud-verified; a PC run is next.
* `LAT-21` sends more, smaller jobs to the pool; with a busy pool they run on the calling thread (never slower than before this change).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Higher idle CPU right after answers | Lower `NEXUS_POOL_SPIN_US` (for example 200), or `NEXUS_MATVEC_POOL=rayon`. |
| Suspect a numeric difference | Run with `NEXUS_MATVEC_POOL=rayon NEXUS_PARALLEL_ATTENTION=0 NEXUS_CPU_KERNELS=classic` and compare token ids; all paths are meant to be identical. |
| Unknown `NEXUS_MATVEC_POOL` value | A warning is printed once and the default (`spin`) is used. |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [`2026-12-06_074610Z_runtime-latency_c6d322a`](../../HistoryTest/runs/2026-12-06_074610Z_runtime-latency_c6d322a/RUN.md) | main vs LAT vs LAT + fat LTO, SmolLM2 135M and Qwen2.5 0.5B, cloud | identical tokens; 1.1x to 2.3x (see plan) |
| [`2026-12-06_074617Z_runtime-latency_c6d322a`](../../HistoryTest/runs/2026-12-06_074617Z_runtime-latency_c6d322a/RUN.md) | full runtime + kernels suite | 1,303 passed, 2 known pre-existing failures |
| [`2026-12-06_074531Z_runtime-latency_fc3d187`](../../HistoryTest/runs/2026-12-06_074531Z_runtime-latency_fc3d187/RUN.md) | lib tests on the merged commit | 975 passed |
| [`2026-12-06_080904Z_runtime-latency_fc5528c`](../../HistoryTest/runs/2026-12-06_080904Z_runtime-latency_fc5528c/RUN.md) | Owner's Windows PC: main vs LAT vs LAT with rayon, both models, pool, lib tests | identical tokens; 1.35x to 3.7x; 968 tests passed |
| [`2026-12-06_082000Z_runtime-latency_66397c0`](../../HistoryTest/runs/2026-12-06_082000Z_runtime-latency_66397c0/RUN.md) | Round 2 cloud A/B: thresholds (`LAT-21`/`LAT-22`), grouped projections (`LAT-8`) | SmolLM2 decode 44 to 75 tok/s; grouped no gain; identical tokens |
| [`2026-12-06_092421Z_runtime-latency_2198145`](../../HistoryTest/runs/2026-12-06_092421Z_runtime-latency_2198145/RUN.md) | full runtime + kernels suite with `LAT-23` | 1,313 passed, 2 known pre-existing failures |
