# Serving runtime: sharded matvec, paged KV, batching, speculative decoding, supervisor

Status of the work that moves modules that used to exist only as simulations onto the real served inference path of
`crates/nexus-runtime` (follow-up of real-run finding `RRW1-09`, bug ledger `RRB-054`). One section per capability;
each says what is wired, what is proven and what is **not** claimed. Standards touched: NIST SC-5, SI-10, SI-13;
OWASP ASVS V5, V12; CWE-20, 362, 400, 754.

## 1. Row-sharded parallel matvec (`sharding`) - implemented, tested with real models

### Overview
Before this change every projection ran on one thread. `matvec_tensor` now splits a large weight matrix into
contiguous row shards (`sharding::plan_row_shards`, the same planner used by the experimental routed-shard tools) and
computes each shard on its own scoped thread, over its own byte range of the memory-mapped tensor and its own
disjoint range of the output vector.

### How it works
```mermaid
flowchart LR
  A[forward_token] --> B[linear / matvec_tensor]
  B -->|rows*cols >= 512K elems and threads > 1| C[plan_row_shards]
  C --> D1[shard 0 thread]
  C --> D2[shard 1 thread]
  C --> D3[shard n thread]
  D1 & D2 & D3 --> E[out rows, disjoint slices]
  B -->|small matrix or threads = 1| F[serial kernel]
```
Every output row is produced by the same per-row kernel as the serial path, so the result is **bit-identical**, not
merely close. All five tensor dtypes are supported (F32, F16, Q8_0, Q4_0, ternary with its scale block). A layout the
planner refuses, or a misaligned F32 mapping, falls back to the serial path.

### How it is secure
- Plan lengths are checked against the real tensor byte length before any slicing (`CWE-125`, `CWE-190`; ASVS V5).
- Thread count is bounded: `NEXUS_MATVEC_THREADS` 1..=16, default CPU count capped at 8 (`CWE-400`, NIST SC-5).
  An invalid value falls back to the default.
- Shards write disjoint `&mut [f32]` chunks obtained with `split_at_mut`; no shared mutable state (`CWE-362`).
- A panicking shard thread is turned into an error, never into a partial answer.

### How to use it
Nothing to do: it is on for matrices of at least 512 K elements. `NEXUS_MATVEC_THREADS=1` turns it off.
`sharded_matvec_count()` reports how many matvecs really ran sharded.

### Dependencies
None new (std threads; `bytemuck` and `nexus-ternary-kernels` already used).

### Limitations
Threads start per matvec (scoped, no pool); matrices under 512 K elements stay serial because start-up would cost
more than it saves. Several concurrent requests each use up to `NEXUS_MATVEC_THREADS` threads, so on a small machine
set the variable lower when serving many clients. No GPU or multi-device sharding: this is CPU row sharding.

### Troubleshooting
Slower than before on a 1-2 core machine: set `NEXUS_MATVEC_THREADS=1`.

### Test evidence
Unit: `threaded_row_sharded_matvec_is_bit_identical_to_serial` (4 dtypes x 2/3/4 threads, bit-for-bit, and asserts
the sharded path really ran). Real models: greedy parity with the Hugging Face reference on SmolLM2-135M and
Qwen2.5-0.5B (`tests/real/runtime/test_greedy_real.py`), and the Qwen2.5-0.5B Q8_0 greedy token ids are identical at
1 and 4 threads. Measured on the 4-core cloud container, Qwen2.5-0.5B Q8_0, 32 tokens: 4.4 tok/s with 1 thread, 11.7
tok/s with 4 threads (2.7x). Run folders are listed in the changelog entry.

Runs: [`2026-11-28_152655Z_runtime-sharded-matvec_7787623`](../../HistoryTest/runs/2026-11-28_152655Z_runtime-sharded-matvec_7787623/RUN.md) (cargo suite, 570 passed, 0 failed, 4 skipped), [`2026-11-28_152853Z_runtime-sharded-greedy_7787623`](../../HistoryTest/runs/2026-11-28_152853Z_runtime-sharded-greedy_7787623/RUN.md) (real-model greedy parity).

## 2. Paged KV cache (`paged_kv` layout, PagedAttention) - implemented, tested with real models

### Overview
`KvLayerCache` now stores keys and values in fixed pages of 16 tokens (`KV_PAGE_TOKENS`) instead of one growing
buffer. Attention gathers through the page list with `gqa_attention_step_paged` (nexus-ternary-kernels), which uses the
same arithmetic in the same order as the contiguous kernel, so results are bit-identical. Pages are claimed one at a time,
a rejected speculative draft is rolled back with `truncate` (pages released, nothing recomputed), and a scheduler can
account memory per page.

### How it is secure
Every page access is bounds-checked against `seq_len` and the page list before slicing (CWE-125); sizes use checked
arithmetic; a stride mismatch on append is refused (CWE-20). Memory is claimed page by page, which lets the batching
scheduler enforce a hard KV budget (CWE-400, NIST SC-5).

### Limitations
Prefix sharing between requests (copy-on-write fork of a common prompt) is **not** wired: each request owns its pages.
SSM (Mamba) layers have no KV and cannot be rolled back, so speculation is disabled for models that contain them.

### Test evidence
Kernel: `paged_gqa_is_bit_identical_to_contiguous`. Engine: `kv_pages_are_claimed_per_page_and_released_on_truncate`.
Real models: HF greedy parity unchanged with paging on (SmolLM2-135M, Qwen2.5-0.5B).

## 3. Stepwise generation session and greedy speculative decoding - implemented, tested with real models

### Overview
`NexusEngine::begin_session` returns a `GenSession` that is advanced by `prefill(chunk)` and `step()`. The serial
`generate*` calls are now a loop over the same session, so the scheduler (section 4) and the single-request path cannot
drift apart. On top of it, **prompt-lookup speculative decoding** (`speculative::PromptLookupDrafter` +
`verify_greedy_speculative_step`) is available: after each token the drafter proposes the continuation of the most
recent matching n-gram, the model scores the chain, accepted draft tokens are emitted and the rejected suffix is rolled
back from the paged KV cache.

### How it works
```mermaid
flowchart TD
  A[sample token t from logits] --> B[emit t: stop, stream, cancel checks]
  B --> C{drafter proposes d1..dk?}
  C -- no --> D[forward t -> logits]
  C -- yes --> E[forward t, d1..dk -> logits chain]
  E --> F[verify_greedy: accept while d_i == argmax]
  F --> G[truncate KV to t + accepted]
  G --> H[emit accepted drafts, continue from logits at last accepted]
```
Every emitted token goes through the same `emit` path as plain decoding (stop tokens, stop sequences, cancellation,
streaming), so the output text and finish reason are the same.

### How to use it
`NEXUS_SPECULATIVE=prompt-lookup` (off by default), optional `NEXUS_SPEC_NGRAM` (1..=16 key length) and
`NEXUS_SPEC_DRAFT` (1..=64 draft length); invalid values keep the defaults. Responses and `run --json` carry a
`speculative` object: `rounds`, `proposed`, `accepted`, `rolled_back`.

### How it is secure
Speculation only runs for greedy decoding (temperature 0, repetition penalty 1) on attention-only models; otherwise
the request silently decodes plainly, so it can never change a sampled or penalised answer (correctness, CWE-754).
Draft length is bounded (CWE-400) and clipped to the remaining token budget and context length (CWE-125).

### Limitations - read this
**No speed-up yet.** The verification chain runs the target model sequentially, one forward per drafted token, because
the engine has no batched multi-token weight pass. Accepted drafts save nothing and rejected drafts cost extra
forwards, which is why it is opt-in. What is proven is correctness: identical output and exact KV rollback. A batched
forward (one weight read for k+1 tokens) is the missing piece for a real gain. Model-based drafting (a second small
model) and stochastic (sampled) speculation are not wired; the stochastic verifier exists in `speculative.rs` only.

### Test evidence
`speculative_greedy_output_equals_plain_and_rolls_back_kv`, `speculation_is_disabled_for_sampling_and_penalties`,
`interleaved_chunked_sessions_match_serial_runs`; real models: `tests/real/runtime/test_serving_real.py` (SmolLM2-135M
and Qwen2.5-0.5B, Q8_0: speculative equals plain; on a repetitive prompt SmolLM2 accepted 30 of 30 proposed tokens).

Runs: [`2026-11-28_153818Z_runtime-paged-spec_92cf28b`](../../HistoryTest/runs/2026-11-28_153818Z_runtime-paged-spec_92cf28b/RUN.md) (cargo, 628 passed, 0 failed, 5 skipped), [`2026-11-28_154008Z_runtime-paged-greedy_92cf28b`](../../HistoryTest/runs/2026-11-28_154008Z_runtime-paged-greedy_92cf28b/RUN.md) (HF greedy parity, paged KV), [`2026-11-28_154206Z_runtime-spec-real_92cf28b`](../../HistoryTest/runs/2026-11-28_154206Z_runtime-spec-real_92cf28b/RUN.md) (speculative equals plain, real models).
