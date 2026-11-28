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
