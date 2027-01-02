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
- Thread count is bounded: `NEXUS_MATVEC_THREADS` 1..=64 or `topology` (physical cores minus one above 4 cores, MDC-2), default CPU count capped at 8 (`CWE-400`, NIST SC-5). Before 2026-12-07 the cap was 16 and larger values silently fell back to the default.
  An invalid value falls back to the default. `serve --cpu-threads` wins over the variable. When neither is given and
  `NEXUS_ECO` is off, a thread count saved with `POST /v1/nexus/runtime/config` is used from the next start on.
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
`NEXUS_SPEC_DRAFT` (1..=64 draft length); invalid values keep the defaults. While `NEXUS_SPECULATIVE` is not set, the
saved setting `speculative_decoding` (`POST /v1/nexus/runtime/config`, or the desktop's Auto panel) turns
`prompt-lookup` on or off from the next request on; `NEXUS_SPECULATIVE=off` wins over it. It does nothing while
continuous batching is on, because the batching scheduler never drafts. It drafts only for answers at temperature 0.
The Auto panel turns it on when the computer waits for its memory: the runtime notes how fast its last answers were
written (three answers of 17 tokens or more, on the CPU, by a model that reads 256 MiB or more per token), measures the
memory bandwidth once, and compares both. From 65 % of the bandwidth on, drafting is switched on. Before that the panel says
what is still missing. Only numbers are kept, in memory, until the runtime stops (`crates/nexus-runtime/src/decode_rate.rs`). Responses and `run --json` carry a
`speculative` object: `rounds`, `proposed`, `accepted`, `rolled_back`, `auto_off`.

**Auto-off (AR-10, 2026-12-06).** After a session has proposed 24 draft tokens, if fewer than 15% were accepted it
stops drafting for the rest of the session (`auto_off: true`) and decodes plainly; the tokens are the same. Measured
on Qwen2.5-0.5B and SmolLM2-135M ([before](../../HistoryTest/runs/2026-12-06_110214Z_runtime-spec-probe_0eb4ba5/RUN.md),
[after](../../HistoryTest/runs/2026-12-06_111147Z_runtime-spec-probe_42d9424/RUN.md)): `early-exit` drafting went from
0.21-0.51x of plain speed (2-9% accepted) to 0.86-0.92x; `prompt-lookup` was unaffected. `NEXUS_SPEC_AUTO_OFF=0`
keeps drafting regardless (for measurements).

**Re-measured after the faster CPU kernels (RTM-18, 2026-12-07).** GGUF Q8_0, 96 tokens, 3 alternating repetitions,
auto-off disabled, cloud VM ([single pass](../../HistoryTest/runs/2026-12-07_062920Z_runtime-spec_763d3c7/RUN.md),
[3 repetitions](../../HistoryTest/runs/2026-12-07_063944Z_runtime-spec_7ad7a61/RUN.md)): tokens equal plain decoding
in all 56 cases. `prompt-lookup` was never slower: SmolLM2-135M copy/summary prompts 1.13-1.36x (best at
`NEXUS_SPEC_DRAFT` 4-8, 71-97 % accepted), Qwen2.5-0.5B 1.04-1.08x (it paraphrases, so few drafts). `early-exit`
stays 0.19-0.22x with 3-6 % accepted. Harness: `tests/real/runtime/spec_remeasure.py --reps 3`.

**Adaptive draft length (RTM-6, opt-in, 2026-12-07).** `NEXUS_SPEC_ADAPTIVE=1` (with `prompt-lookup`) picks the draft
length each round to maximise expected tokens per pass time, `E[A(k)] / c(k+1)` with `E[A(k)] = (1 - a^(k+1)) / (1 - a)`;
`a` is the session's decayed acceptance and `c(W)` the measured time of passes of width `W` (`spec_adaptive.rs`).
`NEXUS_SPEC_DRAFT` stays the upper bound; when the lookup matches, at least one draft is kept so the estimate keeps
learning. Output is unchanged (drafts are verified greedily). Measured: SmolLM2-135M 1.36x / 1.28x on copy / summary
prompts (fixed k=4: 1.19x / 1.18x, k=8: 1.23x / 1.30x) with 97 % of drafts accepted; Qwen2.5-0.5B within noise
([run](../../HistoryTest/runs/2026-12-07_071159Z_runtime-spec_3c8c7fb/RUN.md); the first version stuck at zero
drafts, [run](../../HistoryTest/runs/2026-12-07_065857Z_runtime-spec_d6352ea/RUN.md)).
Since 2026-12-12 the measured `c(W)` table is kept per loaded model (`NexusEngine::width_costs`): each session
publishes the widths it measured and a new session starts from them instead of the prior slope (only finite,
positive entries are taken). Output is still exactly greedy decoding
([run](../../HistoryTest/runs/2026-12-12_124743Z_runtime-rtm6_bc2acae/RUN.md)). Not built: storing the table in a fit card on disk, and choosing the batch width
for parallel chats (PRC-45b).

### How it is secure
Speculation only runs for greedy decoding (temperature 0, repetition penalty 1) on attention-only models; otherwise
the request silently decodes plainly, so it can never change a sampled or penalised answer (correctness, CWE-754).
Draft length is bounded (CWE-400) and clipped to the remaining token budget and context length (CWE-125).

### Limitations - read this
The verification chain now runs as ONE batched weight pass over `tok` plus the drafts (section 6), so accepted drafts
are nearly free; it stays opt-in because a rejected draft still costs its share of the pass. Model-based drafting (a second small
model) and stochastic (sampled) speculation are not wired; the stochastic verifier exists in `speculative.rs` only.

### Test evidence
`speculative_greedy_output_equals_plain_and_rolls_back_kv`, `speculation_is_disabled_for_sampling_and_penalties`,
`interleaved_chunked_sessions_match_serial_runs`; real models: `tests/real/runtime/test_serving_real.py` (SmolLM2-135M
and Qwen2.5-0.5B, Q8_0: speculative equals plain; on a repetitive prompt SmolLM2 accepted 30 of 30 proposed tokens).

Runs: [`2026-11-28_153818Z_runtime-paged-spec_92cf28b`](../../HistoryTest/runs/2026-11-28_153818Z_runtime-paged-spec_92cf28b/RUN.md) (cargo, 628 passed, 0 failed, 5 skipped), [`2026-11-28_154008Z_runtime-paged-greedy_92cf28b`](../../HistoryTest/runs/2026-11-28_154008Z_runtime-paged-greedy_92cf28b/RUN.md) (HF greedy parity, paged KV), [`2026-11-28_154206Z_runtime-spec-real_92cf28b`](../../HistoryTest/runs/2026-11-28_154206Z_runtime-spec-real_92cf28b/RUN.md) (speculative equals plain, real models).

## 4. Continuous batching in the served path (`serving.rs`, `batch::BatchScheduler`) - implemented, tested with real models

### Overview
With `NEXUS_BATCHING=1` every `generate` / `generate_chat` call of a loaded engine (all OpenAI and Ollama chat and
completion routes, streaming and not) is served by one scheduler thread instead of one free-running thread per request.
The scheduler owns a `BatchScheduler` over a `PagedKvCache` page budget and one `GenSession` per running request.
Each tick it (1) takes new requests, (2) preempts and admits under the KV budget, (3) advances every running request
by one prefill chunk or one token. Callers keep the same blocking, streaming API: tokens come back over a channel and
`on_token` returning `false` cancels the request.

### How it works
```mermaid
flowchart LR
  H1[HTTP handler thread] -->|submit| Q[scheduler thread]
  H2[HTTP handler thread] -->|submit| Q
  Q --> S[BatchScheduler + PagedKvCache budget]
  S -->|admit| R[running GenSessions]
  R -->|one chunk or token each per tick| R
  S -->|pages exhausted: preempt latest arrival| W[waiting queue, recompute later]
  R -->|tokens| H1
  R -->|tokens| H2
```
Preemption is by recompute (vLLM style): the victim's session is dropped, its pages are freed, and it is re-run later
from the start with the same seed; tokens already streamed are not sent twice, so the caller sees one uninterrupted,
identical stream. A request preempted four times is failed instead of looping (its prompt plus output cannot fit the
budget).

### How to use it
| Variable | Default | Meaning |
|---|---|---|
| `NEXUS_BATCHING` | off | `1` or `true` turns the scheduler on for every loaded model |
| `NEXUS_BATCH_MAX_RUNNING` | 8 | requests advanced per tick (1..=128) |
| `NEXUS_BATCH_MAX_QUEUED` | 128 | waiting requests before new ones are refused (1..=1024) |
| `NEXUS_BATCH_KV_TOKENS` | 65536 | total KV budget in tokens, rounded to 16-token pages (64..=4194304) |
| `NEXUS_BATCH_PREFILL_CHUNK` | 32 | prompt tokens prefilled per request per tick (1..=4096). A model larger than half the memory reads at least one whole pass per tick, up to 512 tokens, because every pass may read its weights from the disk again ([how prompts are read](prompt-blocks.md)) |
| `NEXUS_BATCH_PREFILL_BUDGET` | 0 (off) | AR-18, opt-in: prompt tokens prefilled per tick across ALL requests, first come first served (0..=65536; 0 = only the per-request chunk). Measured with 4 long prompts arriving while one answer streams (Qwen2.5-0.5B, 4 vCPU), budget 32: the streaming answer took 41 s instead of 71 s, its longest stall fell from 51 s to 15 s, and the 4 prompts finished one after another (19/37/53/68 s, mean 44 s) instead of all at 67 s ([before](../../HistoryTest/runs/2026-12-06_111822Z_runtime-ar18-probe_bfe25cd/RUN.md), [after](../../HistoryTest/runs/2026-12-06_112426Z_runtime-ar18-probe_6e732fd/RUN.md)). Outputs unchanged (test `global_prefill_budget_keeps_outputs`). Security: bounds work per tick (CWE-400). |

| `NEXUS_BATCH_ADMIT` | shortest | R9 (2026-12-07): which waiting request gets the next free slot. `shortest` (default): the shortest prompt, except that a preempted request, or one passed over 8 times, goes first in queue order (no starvation). `fifo`: arrival order (the old behaviour). Measured with 2 running slots, 4 long prompts then 8 short ones (Qwen2.5-0.5B, 4 vCPU): short requests finished in 11.3-11.5 s on average instead of 73-78 s (p95 20-21 s instead of 75-79 s); long requests and total time unchanged ([A/B](../../HistoryTest/runs/2026-12-07_080500Z_runtime-admission_6d02d02/RUN.md); confirmed on the default build: 14.6 s against 89.4 s, [run](../../HistoryTest/runs/2026-12-07_082800Z_runtime-admission_777042b/RUN.md)). |

Invalid values keep the defaults. `GET /api/ps` shows per model `nexus_serving`: `batching` counters (`admitted`,
`preempted`, `finished`, `refused`, `peak_running`; `null` when off), `sharded_matvecs`, `matvec_threads`.

### How it is secure
Hard KV page budget, bounded running set and queue (CWE-400, NIST SC-5); a prompt that can never fit is refused at
submit time with a clear error instead of waiting forever; request ids are generated, not taken from request text
(CWE-20); all accounting happens on one thread (CWE-362); an error in one request is reported to that request only
(CWE-754); the thread holds the engine only while busy, so unloading the engine stops it (CWE-404). While two requests
race to load the same model, only one engine (one budget, one scheduler) is kept. Shortest-first admission cannot
starve a request: one passed over `ADMIT_MAX_SKIPS` (8) times, or one that was preempted, is admitted next in queue
order (CWE-400); a short prompt can still delay a long one by at most 8 admissions.

### Limitations - read this
This is **iteration-level** continuous batching; since section 6 every decoding request of a tick shares one weight
pass. Prefill chunks of different requests still run one request at a time. Speculation is off inside the scheduler.
Prefix sharing is section 8 (opt-in). Recompute preemption wastes the work done so far. The budget
is counted in tokens, not bytes; set it from the model's KV bytes per token and the memory you can spare.

### Choosing the batch width (RTM-6 / PRC-45b, 2026-12-12)
`nexus-fit --batch-width --model F [--max-batch N] [--exhaustive] [--json]` loads the model and measures one decode
step of B parallel sequences (16-token contexts, fastest of 5 after a warm-up step) at the widths a Fibonacci
(golden-section) search over `1..=N` picks, then prints the best `B` as `NEXUS_BATCH_MAX_RUNNING=B` (or use it as
`serve --max-sessions B`). It also prints c(W), the time of one W-token pass of one sequence, which the adaptive draft
scheduler uses. `nexus-fit --card measured ... --measure-widths` stores both in the measured fit card
(`width_cost_us`, `batch_width`), and `NexusEngine::seed_width_costs(&fit_card::width_cost_table(..))` starts the
adaptive scheduler from a stored table. Code: `crates/nexus-runtime/src/batch_width.rs`; CPU only, widths and
repetitions capped (CWE-400), out-of-range values refused (CWE-20).

Cloud result (SmolLM2-135M Q8_0, 4 vCPU, [run](../../HistoryTest/runs/2026-12-12_141214Z_runtime-batchwidth-real_cf8279c/RUN.md)): throughput is flat and noisy above about 8 chats
(about 280 to 350 tok/s); the search used 6 to 7 measurements instead of 16 and its pick measured 81 to 84 % of the
exhaustive best in the same run. c(1) was 7.7 to 11.7 ms but c(2) 24 to 35 ms, so a two-token verify pass costs about 3x
one token on this machine (the batched path's fixed cost); the adaptive scheduler already prices that. The
"8 chats >= fixed-width baseline" bar is a PC check.

### Troubleshooting
`400` "does not fit the batching KV budget": raise `NEXUS_BATCH_KV_TOKENS` or shorten the prompt. Many `preempted`
with low `peak_running`: the budget is too small for the load.

### Test evidence
`serving_batching` (synthetic model; 6 concurrent requests equal serial, a tight budget forces preemption and output is
still identical, oversized prompt refused, cancel works). Real model: `tests/real/runtime/test_batching_real.py` (8
concurrent chat requests against a 192-token budget, replies equal the plain server's replies, preemption observed).
R9 admission: `batch::tests::shortest_first_admission_is_bounded` and the whole suite
[`2026-12-07_081245Z_runtime-admission_777042b`](../../HistoryTest/runs/2026-12-07_081245Z_runtime-admission_777042b/RUN.md)
(lib batch 13 + decode_loop 4 + runtime_integration 65 passed, 0 failed); probe `scripts/real/admission_order_probe.py`.
Batch width (PRC-45b): tests [`2026-12-12_141116Z_runtime-batchwidth_cf8279c`](../../HistoryTest/runs/2026-12-12_141116Z_runtime-batchwidth_cf8279c/RUN.md), cloud measurement [`2026-12-12_141214Z_runtime-batchwidth-real_cf8279c`](../../HistoryTest/runs/2026-12-12_141214Z_runtime-batchwidth-real_cf8279c/RUN.md).

Runs: [`2026-11-28_155610Z_runtime-batching_7c2f9b9`](../../HistoryTest/runs/2026-11-28_155610Z_runtime-batching_7c2f9b9/RUN.md), [`2026-11-28_155801Z_runtime-batching-real_7c2f9b9`](../../HistoryTest/runs/2026-11-28_155801Z_runtime-batching-real_7c2f9b9/RUN.md), [`2026-11-28_155945Z_runtime-server-batching_7c2f9b9`](../../HistoryTest/runs/2026-11-28_155945Z_runtime-server-batching_7c2f9b9/RUN.md), [`2026-11-28_160022Z_runtime-greedy-after-batching_7c2f9b9`](../../HistoryTest/runs/2026-11-28_160022Z_runtime-greedy-after-batching_7c2f9b9/RUN.md) (cargo 631 passed; real batching 4 passed; W1 real-server suite with batching on 11 passed; HF greedy and speculative 11 passed).

## 5. Process supervisor in the running server (`supervised_service.rs`, `supervisor.rs`) - implemented, tested with a real server

### Overview
`supervisor.rs` (`UNX-RUN-02`) was a module nothing called. A `ServiceSupervisor` now lives in the server state. Three
management routes start, list and stop helper processes, and one monitor task per helper notices a crash, waits the
policy backoff (doubling up to a ceiling) and respawns it until the restart budget is spent; a helper that exhausts the
budget stays down with a named reason. A helper that stays up for a full restart window gets its crash history cleared.

### How to use it
Set `NEXUS_SUPERVISOR_DIR` to an absolute directory that holds the allowed helper executables (and
`NEXUS_MANAGEMENT_TOKEN` for the token). Without the directory the feature is off and the routes answer 403.

| Route | Body | Answer |
|---|---|---|
| `POST /v1/nexus/supervisor/start` | `name` (a-z 0-9 - _, max 32), `program` (bare file name in the directory), optional `args` (max 16 x 256 chars), `max_restarts` (0..=10, default 3), `window_secs` (1..=3600, default 60), `backoff_initial_ms` (10..=60000, default 250), `backoff_max_ms` (default 8000), `memory_limit_mb` | 201 with pid and state |
| `POST /v1/nexus/supervisor/stop` | `name` | kills and reaps the helper |
| `GET /v1/nexus/supervisor` | none | `enabled` and per helper `pid`, `state` (`running`, `restarted`, `down`, `refused`), `reason`, `restarts`, `total_crashes`, `last_exit_code`, `uptime_ms` |

### How it is secure
The program is never a caller path: a bare file name resolved inside the operator's directory, canonicalised so a
symlink or `..` cannot leave it, a regular executable file that group and others cannot write (CWE-78, CWE-426,
CWE-59, CWE-732). Argv vector only, no shell; unknown request fields refused; at most 8 helpers; bounded policy values
(CWE-20, CWE-400). Children get the sanitized environment (no inherited secrets, UNX-SEC-06..13) with captured stdio.
All routes are management routes (management token when set, foreign Origin refused, UNX-API-06). Dropping the state
kills the helpers; stop kills and reaps (CWE-404).

### Limitations
Not wired: the orphan
sweep is not called at server start (a recycled pid could be killed; needs a process-identity check first), the
isolation profile (`isolation.rs`) is not selectable through the route, and the helper list is not restored after a
server restart. A helper is a plain process; sandboxing beyond the sanitized environment is the operator's choice.

### Troubleshooting
403 "supervisor is disabled": set `NEXUS_SUPERVISOR_DIR`. 400 "must not be writable by group or others": `chmod 755`.
State `down` with "restart budget spent": the helper crashed more than `max_restarts` times in `window_secs`.

### Test evidence
`serving_supervisor` (restart with a new pid, budget gives up, every unsafe program refused) and
`tests/real/runtime/test_supervisor_real.py` (real server, SIGKILL twice, real SmolLM2 chat still answers).

Runs: [`2026-11-28_161504Z_runtime-supervisor_0d47df9`](../../HistoryTest/runs/2026-11-28_161504Z_runtime-supervisor_0d47df9/RUN.md), [`2026-11-28_161713Z_runtime-supervisor-real_0d47df9`](../../HistoryTest/runs/2026-11-28_161713Z_runtime-supervisor-real_0d47df9/RUN.md), [`2026-11-28_161719Z_runtime-server-after-supervisor_0d47df9`](../../HistoryTest/runs/2026-11-28_161719Z_runtime-server-after-supervisor_0d47df9/RUN.md) (cargo 674 passed, 0 failed, 5 skipped; real supervisor 4 passed; real server and fault suites 10 passed, 1 skipped).

## 6. Batched multi-sequence weight pass (`NexusEngine::forward_batch`) - implemented, tested with real models

### Overview
Decoding a token reads every weight matrix once; with one token per pass that is the whole cost on CPU (memory
bound). `forward_batch` runs several tokens through the model layer by layer so each matrix is read **once per layer
for all of them**. It serves three callers: chunked prefill (a chunk of up to 64 prompt tokens, logits only for the
last), speculative verification (`tok` plus drafts in one pass) and the batching scheduler (one pass per tick for all
decoding requests).

### How it works
`matvec_tensor_batch` walks the weight matrix in row chunks of about 256 KiB; each chunk is applied to every input of
the batch while it is hot in cache, using the same per-row kernels as the single-vector path, so every output is
bit-identical to `forward_token`. Threads split disjoint row ranges as in section 1. Items of the same sequence appear
in position order and share its KV cache: the Q/K/V of all items are computed first, then each item appends its key and
attends over the prefix (`attn_post_qkv`, the same code the single-token path uses). Mixture-of-experts models group the
items by expert, so each chosen expert is read once ([how prompts are read](prompt-blocks.md)). Models with recurrent layers
other than Gated DeltaNet (Mamba, short convolutions), or with tensors on a GPU, fall back to one `forward_token` per
item. `GenSession::step` is split into
`begin_step` / `complete_step` so the scheduler can run many sessions' steps in one `forward_batch`.

### How it is secure
Batch size is capped (`MAX_BATCH_ITEMS` = 128, and `MAX_PROMPT_BLOCK` = 512 for the prompt of one sequence, CWE-400); token
ids, positions and state indices are validated before any
work (CWE-20, CWE-125, ASVS V5.1); results equal the serial path bit for bit, so batching cannot change an answer or
leak one request's data into another (each item only touches its own state; tested). `NEXUS_BATCHED_FORWARD=0` switches
it off.

### How to use it
On by default. `NEXUS_BATCHED_FORWARD=0` restores one token per weight pass (for A/B measurements and bisecting).

### Measured gain (real models, 4 vCPU cloud container, Q8_0, greedy)
| model | prefill 360 words | 8 concurrent requests | prompt-lookup speculation |
|---|---|---|---|
| SmolLM2-135M | 17.3 s -> 5.2 s (x3.3) | 6.6 s -> 3.5 s (x1.9) | 6.6 s -> 2.2 s (x3.0) |
| Qwen2.5-0.5B | 32.1 s -> 9.7 s (x3.3) | 17.9 s -> 12.4 s (x1.4) | 11.9 s -> 4.1 s (x2.9) |
Output text was identical in every case. The gain on other machines depends on memory bandwidth and core count.

### Limitations
Per-token attention, norms and RoPE are not batched (they are small next to the weights). The concurrent gain is
smaller than the prefill gain because decode batches hold at most one token per request. Prefill chunks of different
requests still run separately. GPU and non-dense models do not use it.

### Test evidence
`serving_session::forward_batch_is_bit_identical_to_forward_token`, the existing session/batching tests (now on the
batched path) and `tests/real/runtime/test_batched_forward_real.py`.

Runs: [`2026-11-28_163144Z_w1-batched-forward_7b864ac`](../../HistoryTest/runs/2026-11-28_163144Z_w1-batched-forward_7b864ac/RUN.md) (real models, identical output, gains x3.1/x1.7/x2.7 SmolLM2 and x3.3/x1.5/x2.9 Qwen), [`2026-11-28_163428Z_runtime-batched-forward_7b864ac`](../../HistoryTest/runs/2026-11-28_163428Z_runtime-batched-forward_7b864ac/RUN.md) (cargo 646 passed, 0 failed, 4 skipped), [`2026-11-28_163642Z_runtime-serving-real-after-bf_7b864ac`](../../HistoryTest/runs/2026-11-28_163642Z_runtime-serving-real-after-bf_7b864ac/RUN.md) (real serving, batching, supervisor and server suites, 25 passed).

## 7. Supervisor health probe (`backend.ping`) - implemented, tested with a real server

### Overview
A helper can be alive but stuck. With `"health_probe": true` in `POST /v1/nexus/supervisor/start` the monitor sends the
`backend.ping` frame (4-byte length + JSON-RPC) to the helper every `health_interval_secs` (1..=300, default 10) and waits
`health_timeout_ms` (50..=30000, default 2000) for `{"result":{"pong":true}}`. After `health_failures` (1..=10, default
3) failed probes in a row the helper is killed; the normal exit path then restarts it under the restart budget, so a
helper that keeps hanging ends as `down` like one that keeps crashing. It is opt-in because plain helpers need not speak
the protocol. `GET /v1/nexus/supervisor` shows `health: {probe, probes, consecutive_failures, last_ok, killed_unhealthy}`.

### How it is secure
The pipes are taken out of the supervisor lock and read on a blocking thread under a timeout, so a silent helper cannot
block `stop` or other helpers (CWE-400, NIST SC-5); frames are bounded by the protocol ceiling and the answer body is
never echoed (CWE-209); settings are range-checked and refused without the opt-in (CWE-20); the kill reuses the
reaping and restart-budget path (CWE-404, SI-13). The orphan sweep stays **off** (a recycled pid could be killed).

### Limitations
Probe results are not used to hold back traffic (helpers are not yet routed to). A helper that answers pings from a
separate thread while its work is stuck looks healthy. Stdout of a probed helper is reserved for protocol frames.

### Test evidence
`serving_supervisor::health_probe_keeps_a_healthy_helper_and_restarts_a_silent_one` and
`tests/real/runtime/test_supervisor_real.py` (a real Python helper speaking the framing stays up; a silent one is
killed and replaced; the server keeps answering).

Runs: [`2026-11-28_164451Z_runtime-health-probe_d74bd20`](../../HistoryTest/runs/2026-11-28_164451Z_runtime-health-probe_d74bd20/RUN.md) and [`2026-11-28_164702Z_runtime-health-probe-real_d74bd20`](../../HistoryTest/runs/2026-11-28_164702Z_runtime-health-probe-real_d74bd20/RUN.md) (first pass, before the batched pass was merged into the branch); final: see the two `runtime-health-probe*-final` runs in `HistoryTest/runs/` (cargo 679 passed, 0 failed, 5 skipped; real supervisor, batching and serving suites 15 passed).

## 8. Prefix sharing (`NEXUS_PREFIX_CACHE`) - implemented, tested with a real model

### Overview
Chat requests often start with the same long system prompt. Recomputing its KV for every request wastes the most
expensive part of a short answer. With `NEXUS_PREFIX_CACHE=<entries>` (0..=64) the engine keeps the KV
pages of recent prompts and a new session whose prompt starts the same way **shares** those pages and prefills only the
rest. `NEXUS_PREFIX_CACHE_TOKENS` caps the total cached prompt tokens and `NEXUS_PREFIX_CACHE_MIB`
(16..=65536) caps their bytes (counted as f32 keys and values, an upper bound). A prompt beginning over
one of these limits is not kept, so the next request with it reads it again. The runtime writes this to its log once per
loaded model, with the sizes and the limit and without any prompt text.

**Server default (`LC-40`, 2026-12-07): the HTTP server turns it on (8 entries) for every model it loads, unless
`NEXUS_PREFIX_CACHE` is set, continuous batching is on (its KV budget does not count cached pages), or the runtime
runs the `p2p-ai` profile.** Engines loaded as a library keep it off. A desktop chat re-sends the whole conversation
every turn, so without the cache every turn re-ran the system prompt and all earlier turns. Measured on Qwen2.5 0.5B
Q8_0 (cloud, 4 vCPU), a 5-turn chat after a ~870-token system prompt: time to first token of turns 2-5 went from
7.4-9.0 s to 0.44-0.56 s, same tokens ([run](../../HistoryTest/runs/2026-12-07_082137Z_runtime-latency_f2a6568/RUN.md)).
Changing the KV page format (`set_kv_store`) drops cached prefixes. `NEXUS_PREFIX_CACHE=0` turns it off.

**Room for long agent sessions (`BML-7`).** A coding agent sends its whole history again with every turn, and 512 MiB
holds only about 2,300 tokens of Qwen3-0.6B or 9,300 tokens of Qwen2.5-1.5B. A longer history was read again each time.
The server now sizes the two limits itself, unless the variables set them:

| Case | Byte limit | Token limit |
|---|---|---|
| The model's weights are at most half of the memory | one eighth of the memory, 512 MiB to 8 GiB | 131,072 |
| The weights are over half of the memory, or the memory size is unknown | 512 MiB | 131,072 |
| Library use | 512 MiB | 16,384 |

The memory size is the one of the container or service where there is a smaller limit ([memory limits](memory-limits.md)).
While the computer has less than 2 GiB of free memory, the cache goes back to 512 MiB at its next change. The limits are
per loaded model: several loaded models can each use their own. The free memory is only looked at when the cache changes,
so memory taken by another program in between is not given back before the next request. `NEXUS_PREFIX_CACHE_MIB=512`
gives the old limit. `/api/ps` shows `cached_bytes`, `limit_bytes` and `limit_tokens`.

Measured on the cloud machine with Qwen3-0.6B Q8_0 and a history of 4,382 tokens: the second turn took 58 to 106 seconds
before (nothing was kept) and 1.4 to 1.7 seconds after, with the same answers
([run](../../HistoryTest/runs/2026-12-26_221034Z_runtime-bml_fca0249/RUN.md)).

**Callers that must stay apart.** Kept prompts are matched by their tokens alone. Someone who can time an answer could
learn from a fast one that another caller sent the same beginning (CWE-524, CWE-208).

| Mode | Reuse between requests |
|---|---|
| One person on this computer, no tenant headers | on |
| Any request with `x-nexus-tenant` or `x-nexus-workspace` | off for the whole process from that request on, every caller and model, until restart; what was kept is dropped |
| `p2p-ai` profile (many people behind a gateway; the only mode that listens beyond this computer) | off, also on disk |
| Zero-retention mode | off |

The runtime has no sign-in of its own and cannot check who a caller is, so it does not sort kept prompts by caller. A
caller can only switch reuse off with these headers, never on (open row `BML-16`: keep them per tenant instead).
Setting `NEXUS_PREFIX_CACHE` yourself keeps your choice in the first three rows. Do not set it on a `p2p-ai` node, and
set `NEXUS_PREFIX_CACHE=0` when several people reach the runtime without either header, for example through a gateway of
your own: the runtime cannot tell them apart. Kept prompts are not tied to a chat session or a workspace, and the runtime
has no call that deletes one; they go when newer prompts push them out, when the model is unloaded or when the process
ends.

**Across restarts (NXDB-32, opt-in, 2026-12-12):** with `NEXUS_PREFIX_DISK_DIR` set, reused prefixes are also kept on
disk and the first matching request after a restart reads them (hash-checked, first page recomputed and compared
bit for bit) instead of recomputing them. See [prefix-disk-cache.md](./prefix-disk-cache.md).

### How it works
`KvLayerCache` pages are `Arc`-shared. At the end of prefill a session offers its whole-page prompt prefix to the
cache (an `Arc` clone per page, no copy). `begin_session` finds the entry with the longest common whole-page prefix
(never the last prompt token, so the session always has logits to start from), clones its page list and starts
prefilling after it. Appending to a shared page copies it first (copy-on-write), so no session can change another's
cache. Only attention-only models take part (an SSM state cannot be shared page-wise). Works in the serial path, in
the batching scheduler and after a preemption restart. Counters: `/api/ps` -> `nexus_serving.prefix_cache`
(`entries`, `cached_tokens`, `cached_bytes`, `limit_bytes`, `limit_tokens`, `hits`, `misses`, `reused_tokens`, `late_hits`, and the AR-20 counters below).

**Late lookup (`AR-02`, 2026-12-06, from Arena's `arena-nexus-engine` chapter 53 patch B).** When two requests with
the same long prompt start together, both miss the cache at creation. A session that missed now checks the cache once
more just before it runs its first prompt token; if the other request has finished and offered the prefix by then,
the session attaches those pages and skips that work. Only an untouched session qualifies (nothing processed, no
pictures, no injected tokens, no session adapter, attention-only model), so the attached KV is exactly what it would
have computed. A late hit counts in `hits`, `reused_tokens` and `late_hits`; the earlier miss is not counted twice.

**Prefix flights (`AR-20`, 2026-12-07, Arena chapter 53 patches A and D).** The late lookup only helps when the other
request has finished its prompt. In a burst every request runs its first prefill chunk in the same scheduler tick, so
all of them computed the shared prompt again: measured with 8 requests sharing an ~880-token system prompt on
Qwen2.5-0.5B, 7 of 8 duplicated 864 tokens and the burst took 85-88 s against 12-14 s when one request went first.
Now each session that misses records a *flight* (its whole-page prompt prefix, in memory only). In the serving loop a
session that has not started its prompt asks `GenSession::prefix_wait()` before each prefill chunk; it waits (skips
that tick) while an **earlier** flight shares at least 64 more tokens with it and has at most twice that many tokens
left. When the earlier request publishes its prefix, the waiting session's late lookup attaches the pages. Same burst:
12.7-13.8 s (6.3-6.7x faster, as fast as a warm cache), 0 duplicate tokens. Plain `prefill` (CLI, `generate`) never
waits. On by default whenever the prefix cache is on; `NEXUS_PREFIX_FLIGHTS=0` turns it off. Attribution: design from
Arena's `arena-nexus-engine` chapter 53; the one-producer/many-followers pattern is the familiar duplicate-call
suppression of Go's `singleflight` (idea only, no code copied).

Counters: `cold_overlaps` / `overlap_tokens` (sessions that missed while an earlier fill of the same prefix was
running), `duplicate_fills` / `duplicate_tokens` (of those, sessions that computed the prefix anyway),
`ready_count` / `ready_ms_total` / `ready_ms_max` (time from a cold session's creation to its prompt being processed),
`flight_followers` / `flight_wait_ticks` (sessions that waited, and the ticks they waited).

### How it is secure
Bounded by entry count and total tokens with LRU eviction (CWE-400). Reuse is exact: causal attention makes a token's
KV depend only on the tokens before it, and the batched pass is bit-identical to the serial one, so output equals a cold
run (tested). Copy-on-write prevents cross-request writes (CWE-362). **Accepted risk:** a request that reuses another
user's prefix is faster, a timing signal that can reveal that a prompt prefix was seen before (CWE-208). The server turns it
on only where one person uses the runtime (the default loopback bind); `--profile p2p-ai`, the only mode that
serves other people, calls `set_prefix_cache_default(false)` before serving, so there it stays off unless
`NEXUS_PREFIX_CACHE` is set. Do not set it there without accepting that risk. Memory is bounded by entries, tokens
and bytes (CWE-400, CWE-770). Prefix flights add the same kind of signal (a request may wait for another
request's prompt) under the same single-tenant assumption.

**Prefix flights are bounded.** A session only waits for a flight that started before it, so waits cannot form a cycle
(CWE-833); at most 4096 ticks and never for a flight older than 600 s or one whose session ended or was dropped (the
flight's guard removes it), so a cancelled request cannot hold others (CWE-400). At most 64 flights are tracked. A
forked (cloned) session owns no flight. Pages are attached only through the late lookup's gates, so output is
unchanged (tested). Flight prefixes stay in engine memory and are never logged or exported (CWE-532).

**Hot sessions (`MPX-10`, `NEXUS_LINGER_SESSIONS`, `NEXUS_LINGER_TOKENS`).** A request can also keep its finished
answer's KV for its own next turn (`nexus_linger_secs`, then `nexus_resume`). That store has no content lookup: an
entry is found only by its single-use random id, so it carries none of the timing risk above and is on by default
(4 sessions, 65536 tokens; `NEXUS_LINGER_SESSIONS=0` turns it off). See
[mid-prompt extensions](mid-prompt-extensions.md).

### Limitations
Whole 16-token pages only. The batching scheduler still counts a shared prefix in its own KV budget (conservative).
Entries live as long as the engine; there is no TTL. Not used for SSM or hybrid models.

### Measured (real SmolLM2-135M, Q8_0, chat with a ~450 token system prompt, 4 vCPU)
First request 2.7 to 3.0 s, later requests with the same system prompt 0.49 s; replies identical to a server without the
cache, serial and with batching on.

### Test evidence
`serving_session::prefix_sharing_reuses_pages_and_equals_cold_runs` (pages shared, copy-on-write keeps cached pages
intact, bounds), `serving_session::late_prefix_lookup_attaches_pages_filled_after_session_creation` (two cold
sessions, the second takes a 64-token late hit and its tokens equal a cold run),
`serving_session::prefix_flight_counters_see_cold_duplicate_fills`,
`serving_session::prefix_flight_follower_waits_then_reuses_pages` (waits, then same tokens as a cold run; a dropped
filler is not waited for), `scripts/real/prefix_flight_probe.py` (burst A/B) and
`tests/real/runtime/test_prefix_sharing_real.py`.

Runs: [`2026-11-28_170033Z_runtime-prefix-sharing_f411114`](../../HistoryTest/runs/2026-11-28_170033Z_runtime-prefix-sharing_f411114/RUN.md) (cargo 680 passed, 0 failed, 5 skipped), [`2026-11-28_170253Z_runtime-prefix-sharing-real_f411114`](../../HistoryTest/runs/2026-11-28_170253Z_runtime-prefix-sharing-real_f411114/RUN.md) (real prefix sharing plus serving, batching, supervisor and batched-forward suites, 18 passed).
AR-20: [`2026-12-07_074000Z_runtime-prefix-instrumentation_bb30674`](../../HistoryTest/runs/2026-12-07_074000Z_runtime-prefix-instrumentation_bb30674/RUN.md)
(counters on a cold burst), [`2026-12-07_075000Z_runtime-prefix-flights_e2383b9`](../../HistoryTest/runs/2026-12-07_075000Z_runtime-prefix-flights_e2383b9/RUN.md)
(flights off 84.8/87.6 s, on 12.7/13.8 s), [`2026-12-07_075221Z_runtime-prefix-flights_e2383b9`](../../HistoryTest/runs/2026-12-07_075221Z_runtime-prefix-flights_e2383b9/RUN.md)
(runtime_integration 65 passed, 0 failed, 3 ignored).

### Attention over the shared prefix is computed once (RTM-10, 2026-12-26)

Sessions that share prefix pages used to read those pages once per session in every decode step. For a small batch the
runtime judged the work too small for its shared path, because it counted only the new tokens. It now counts the tokens
each session already holds. With enough work, all sessions of a step go through one pass that reads each shared page
once for all of them. Every number is the same, bit for bit.

Qwen2.5-0.5B Q8_0, 4,096 shared tokens, one decode step, cloud, 4 vCPU ([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)):

| Sessions | Before | Now | Faster |
|---|---|---|---|
| 1 | 45.1 ms | 44.7 ms | 1.0x |
| 2 | 105.9 ms | 94.6 ms | 1.1x |
| 4 | 227.2 ms | 110.3 ms | 2.1x |
| 8 | 297.2 ms | 146.2 ms | 2.0x |

On by default. `NEXUS_PREFILL_ATTN_ITEMS=0` gives the old path for comparison.

## 9. Supervisor isolation profiles and the orphan sweep - implemented, tested with real processes

*Added 2026-11-29 (thread "Close remaining cloud-only gaps"); closes the `UNX-RUN-02` gap that the isolation profile and the orphan sweep were not reachable from the server.*

### Overview
Two parts of `supervisor.rs` existed but no route reached them: the isolation profile (`UNX-RUN-03`) and the orphan sweep (`UNX-RUN-24` leg). The sweep was kept off on purpose because it killed recorded pids blindly, and a pid can belong to another program after a crash. Both are now on the server path, and the sweep only kills a process it can prove is the helper it recorded.

### How it works
- `POST /v1/nexus/supervisor/start` takes `isolation`: `cpu-parser` or `gpu-helper`. The spawn applies the profile: no-new-privs, die-with-parent, rlimits and a seccomp filter. `gpu-helper` has no network and cannot reach into other processes; `cpu-parser` also changes no file ([all rules](../files/helper-sandbox-calls.md); until 2026-12-22 `cpu-parser` had no filter unless the program installed one itself). Any other value is a 400; a platform that cannot enforce the profile (anything but Linux x86_64) refuses the start before anything spawns.
- Every helper the supervisor starts or respawns is recorded in `<models>/.nexus-backend-supervisor.json` with its pid and **process identity**: the start tick from `/proc/<pid>/stat` (field 22) and the machine boot id. The record is removed on stop and when a helper is given up. The file holds names, pids, ids and ticks only, no paths, and is written owner-only through a temporary file and a rename.
- At server start (and on `POST /v1/nexus/supervisor/sweep`) records from an earlier run are read. A record is killed only when its process is alive and its identity is exactly the recorded one. A dead pid is pruned; a pid now held by another process, or a record without an identity, is pruned and left alone. The current run's helpers are never touched.
- `GET /v1/nexus/supervisor` now also shows each helper's `isolation`, `isolation_enforced_here`, `state_recorded` and `orphan_sweep_at_start` (`killed`, `pruned_dead`, `skipped_unverified`).
- The `UNX-RUN-24` helper registry (`helper_lifetime.rs`) had the same blind kill in its start-up sweep (including `taskkill /F` on Windows). It now records the identity at registration and terminates only on an exact match too.

### How it is secure
| Threat | Control | Standard |
|---|---|---|
| A reused pid makes the sweep kill an unrelated program | identity check (start tick + machine boot), fail safe on other platforms | CWE-283, CWE-367 |
| A helper runs without the requested sandbox | profile applied before exec; unenforceable profile refuses the start | CWE-636, NIST SC-39 |
| Unknown profile names silently ignored | allow-list, 400 | CWE-20 |
| State file reveals paths or is half-written | no paths, owner-only, temp file + rename | CWE-200, CWE-732 |
| Sweep or record races between the routes and the monitors | one lock serialises writers | CWE-362 |

### How to use it
```bash
export NEXUS_SUPERVISOR_DIR=/opt/nexus/helpers   # absolute, operator-owned
nexus-runtime ...                                 # sweeps an earlier run's helpers at start
curl -s -X POST localhost:11436/v1/nexus/supervisor/start \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"name":"asr","program":"whisper-worker","isolation":"gpu-helper"}'
curl -s -X POST localhost:11436/v1/nexus/supervisor/sweep -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"
```
`NEXUS_SUPERVISOR_SWEEP=0` turns the start-up sweep off (the manual route stays).

### Limitations and known risks
- Isolation is enforced on Linux x86_64 only; elsewhere an isolated start is refused (fail closed), and helpers without `isolation` start as before.
- The sweep kills on Linux only; on Windows and macOS it prunes records without killing, so a helper left behind by a crash keeps running there until the user ends it.
- A helper that daemonises (forks and exits) leaves a child the supervisor never recorded.
- stderr of helpers is captured but not drained; a helper writing a lot to stderr can block (pre-existing, `TODO`).

### Troubleshooting
- 400 `isolation must be "cpu-parser" or "gpu-helper"`: fix the value.
- 400 `isolation profile ... cannot enforce it`: run on Linux x86_64 or start without `isolation`.
- `skipped_unverified` above 0 at start: a recorded pid now belongs to another process (or the record predates identities); nothing was killed.

### Test evidence
`crates/nexus-runtime/tests/runtime_integration.rs`, module `serving_supervisor`: `isolation_profile_is_applied_to_the_real_helper_process` (reads `NoNewPrivs: 1` and `Seccomp: 2` back from `/proc/<pid>/status` of the real helper), `orphan_sweep_kills_a_previous_runs_helper_but_never_a_reused_pid` (a real helper left by a leaked supervisor is killed by the next run; a live bystander process named by forged records survives), `supervisor_routes_start_an_isolated_helper_and_sweep` (the HTTP routes). Run: [`2026-11-29_013402Z_runtime-supervisor_ed37304`](../../HistoryTest/runs/2026-11-29_013402Z_runtime-supervisor_ed37304/RUN.md) (cargo `nexus-runtime` 703 passed, 0 failed, 6 skipped).

