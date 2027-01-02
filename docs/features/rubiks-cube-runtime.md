# Rubik's Cube runtime: layer-slice lattice (RCR-1)

*Added 2026-11-30. Code: `crates/nexus-runtime/src/cube.rs`, `engine.rs` (`forward_token_layers`,
`forward_batch_layers`, `forward_batch_head`). Plan and later tasks:
[`roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md`](../roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md). Owner's specs:
[`architecture/rubiks-cube-runtime/`](../architecture/rubiks-cube-runtime/).*

## 1. Overview

The Rubik's Cube runtime treats a loaded model as a stationary lattice of weight slices and rotates sessions
through it, instead of running one prompt through the whole model at a time. RCR-1 builds the first axis, depth:

- a loaded model's layers are cut into contiguous **layer slices** over the one memory-mapped weight file;
- a batch of tokens (a **tile**) carries its residual stream from slice to slice;
- tiles of different sessions can sit at different slices at the same time, and the result is bit-identical to
  the ordinary whole forward pass.

This is the primitive the cube scheduler (RCR-2), mid-prompt injection (RCR-4), slice-swept serving of models
larger than RAM (RCR-7) and cube folding (RCR-8) build on. On its own it adds no speed: it makes the forward pass
interruptible at slice boundaries without changing its arithmetic.

## 2. How it works

```mermaid
flowchart LR
  A[cube_begin: validate items, token embeddings] --> B[cube_advance slice 0: layers 0..a]
  B --> C[cube_advance slice 1: layers a..b]
  C --> D[...]
  D --> E[cube_finish: output norm + LM head]
```

- `plan_layer_slices(engine, n)` cuts `0..L` into `n` contiguous ranges with about equal weight bytes, from the
  manifest's tensor sizes (no weight is read). Each `LayerSlice` has `index`, `layer_start`, `layer_end`,
  `weight_bytes`.
- `NexusEngine::cube_begin(states, items)` checks the batch exactly like `forward_batch` and builds every item's
  residual with `token_embedding` (including Gemma's embedding scale).
- `NexusEngine::cube_advance(states, tile, slice)` runs the tile through one slice. Models on the batched path
  (plain Llama-style layers) use `forward_batch_layers`, which reads each weight once for all items. Other models
  (MoE, MLA, Mamba, hybrid, Gemma / Phi variants) run each item through `forward_token_layers` in item order.
  Both are the same code the whole pass uses: `forward_token` is now embedding + `forward_token_layers(0..L)` +
  head, and `forward_batch` is embedding + `forward_batch_layers(0..L)` + `forward_batch_head`.
- `NexusEngine::cube_finish(states, tile)` applies the output norm and LM head for items with `want_logits` and
  counts processed tokens.

Why cutting is exact: each layer reads only the residual and its own per-layer state (that layer's KV cache or SSM
state). Running layers `0..a` then `a..L` performs the same operations on the same values in the same order.

### Cube scheduler (RCR-2, part 1)

`cube_sched.rs` holds `CubeScheduler`, a pure state machine (no model access) that says on every tick which
sessions run which slice. Sessions at the same slice form one tile, so the slice's weights are read once for all.

- `CubeMode::Ring` (mode A): sessions enter only at a cycle boundary (every `slices` ticks); fixed cohort, predictable latency.
- `CubeMode::WorkStealing` (mode B): a slot freed by a finished or yielded session goes to the next waiting session on the next tick.
- `submit`, `tick` (returns `SliceWork { slice, sessions, completes }`), `report(id, Continue | Yield | Finished)`, `resume`, `cancel`, `stats`.
- `CubeConfig`: `slices`, `max_sessions` (the number of virtual models), `max_queued`, `max_per_slice`, `mode`; all validated.

It is a library with unit tests. The HTTP server does not use it: requests are scheduled by the batching scheduler in
`serving.rs`, and there is no flag, variable or setting that switches the cube scheduler on. The benchmark showed no
speed gain from it on one computer, so it was not connected.

### Mid-prompt injection (RCR-4, Safe Mutation Windows)

A running `GenSession` takes new context between two decode steps, without a restart and without touching other
sessions:

- `inject_tokens(&[u32])`: raw ids (agents, tool results already tokenized).
- `inject_text(&str)`: ordinary text; markup is NOT turned into control tokens.
- `inject_user_turn(&str)`: closes the assistant turn, adds a user message, opens a new assistant turn, with the
  model's own markers (ChatML and Llama 3 templates today; others return an error and can use raw tokens).
- `pending_injection()`, `injected_tokens()`; mailbox cap `MAX_INJECT_TOKENS` (4096).

At the next `begin_step` the queued tokens run as a delta prefill at positions `cursor..cursor+k` (RoPE and KV
continue; nothing is recomputed); the next token is sampled from the logits after the last injected token. The
result equals a session whose prompt already held those tokens (tested on dense, Mamba and hybrid models).

```rust
s.inject_user_turn("Stop counting now. Reply with only the word DONE.")?;
s.step(&mut on_token)?; // continues with the new instruction
```

Real run: Qwen 2.5 0.5B counting to 40 answered "DONE" after the injection (`examples/cube_inject_demo.rs`).

**Batched serving (RCR-4 part 2).** A request served by the continuous-batching scheduler can be injected into
from another thread:

```rust
let req = engine.submit_batched(prompt_ids, &params)?; // batching must be enabled
let inj = req.injector();                                // cloneable, Send
inj.inject(&ids)?;                                       // applied at the request's next step boundary
let result = req.wait(|tok, piece| true)?;
let points = inj.applied_at();                           // emitted-token counts where injections entered
```

The scheduler drains each request's mailbox just before that request's decode step, charges the injected tokens
to the shared paged-KV budget, and logs `(emitted count, ids)`. If the request is later preempted and recomputed,
the log is replayed at the same emitted counts, so the output does not change. An injection that does not fit
the KV pool this tick stays queued for a later boundary. Counters `injected` and `injections_replayed` appear in
the batching stats.

**Cancel (barge-in).** `RunningRequest::cancel()`, or a cloneable `Canceller` from `RunningRequest::canceller()` used
on another thread while `wait` blocks, ends the request at its next step boundary, before any more prefill or decode,
with finish reason `"cancelled"`; `wait` returns the tokens produced so far. `GenSession::cancel()` does the same
for a stepwise session. The serial `generate_chat_injectable` path does not take a canceller yet.

**Over HTTP (RCR-4 part 3).** A streamed chat opts in with `"nexus_inject": true`:

```sh
curl -N http://127.0.0.1:11436/v1/chat/completions -H 'Content-Type: application/json' -d '{
  "model": "qwen2.5-0.5b", "stream": true, "nexus_inject": true,
  "messages": [{"role": "user", "content": "Count from 1 to 40."}]}'
# first frame: {..., "nexus_session": "<32 hex>", "nexus_inject_url": "/v1/nexus/sessions/<id>/inject"}

curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/inject -H 'Content-Type: application/json' \
  -d '{"content": "Stop counting. Reply with DONE."}'
# 202 {"queued_tokens": 21}
```

- Body: `content` (1..=32768 bytes, required) and `as`: `"user_turn"` (default; closes the assistant turn and adds
  a user message with the model's own markers, ChatML and Llama 3 today) or `"text"` (plain text in the current
  turn). Other fields are refused.
- The final frame carries `nexus_injections_applied`: the emitted-token counts where injections entered. An
  injection accepted just as the answer ended is not listed.
- Responses: `202` queued; `400` bad body, content gate refusal, or a template without user-turn markers; `404`
  for unknown, malformed or ended ids (all alike).
- `nexus_inject` is refused without `"stream": true`, with images, or with active tools.
- Works with batching on or off (`NexusEngine::generate_chat_injectable`); both paths give the same output for the
  same injection points.

### Rollback checkpoints and branches (RCR-6)

A running `GenSession` can save its exact point and return to it, or split into two independent branches:

```rust
let cp = session.checkpoint();          // cheap: KV pages shared copy-on-write, SSM state copied
session.inject_tokens(&ids)?;           // try something
session.step(&mut cb)?;
session.rollback(cp)?;                  // continue exactly as if the injection never happened
let mut branch = session.fork();        // a second session from this point; the original is unaffected
```

- After `rollback` the session produces exactly the tokens it would have produced from the checkpoint (KV caches,
  SSM states, sampler random state, stop and UTF-8 buffers, pending injections are all restored), for attention,
  MoE, Mamba and hybrid models.
- A checkpoint from another model's session is refused.
- Text already streamed to a client after the checkpoint cannot be recalled; the caller tells its client to drop
  it (`SessionCheckpoint::generated` gives the count at the checkpoint).
- Evidence: real models [`2026-12-01_105000Z_runtime-cube_95c6738`](../../HistoryTest/runs/2026-12-01_105000Z_runtime-cube_95c6738/RUN.md); full suite [`2026-12-01_105504Z_runtime-cube_95c6738`](../../HistoryTest/runs/2026-12-01_105504Z_runtime-cube_95c6738/RUN.md) (1043 passed, 0 failed).

### Undo an injection while it runs (RCR-6 follow-up)

A running request can take back its last injection. The session goes back to a checkpoint taken just before the
injection and continues exactly as if it had never been sent.

- Engine: `Injector::request_undo()` returns `Dequeued` (the injection had not entered yet and was removed from
  the queue) or `Scheduled` (it is undone at the next step boundary). `Injector::undone_at()` lists the token
  counts the generation was rolled back to; a client drops what it received after that many tokens.
  `Injector::undo_refused()` counts undos that had nothing to take back.
- Serial path and batching scheduler both keep up to `MAX_UNDO_POINTS` (8) checkpoints per request, oldest
  dropped first. In the scheduler the undone KV rows go back to the shared pool. A request that was preempted
  (recomputed) since its injection has no checkpoint for it, so that undo is refused, not guessed.
- HTTP: `POST /v1/nexus/sessions/{id}/undo` with the stream's capability id answers `202 {"undo": "dequeued" |
  "scheduled"}`. The first stream frame now also carries `nexus_undo_url`. On a rollback the stream sends a frame
  with `"nexus_rollback": {"tokens": n, "keep_bytes": b, "keep_chars": c}` before the regenerated text: keep the
  first `c` characters (`b` bytes) of the content received so far and append from there. The last frame lists
  `nexus_injections_undone` and `nexus_undo_refused`. Works on `/v1/chat/completions`, `/api/chat` and
  `/api/generate`; a tool-call turn is buffered, so it only reports the counts.
- The middleware proxy relays undo for native streams (`POST /api/nexus/sessions/{id}/undo`) and the desktop chat
  shows **Undo added message** (see `mid-prompt-injection.md`, 2026-12-01).

```bash
curl -s -X POST http://127.0.0.1:11436/v1/nexus/sessions/$SID/undo
# {"undo":"scheduled"}
```

### Benchmarks and KV telemetry (RCR-14)

`/api/ps` (`batching`) now also reports `kv_pages_used`, `kv_pages_peak`, `kv_pages_total`, `kv_tokens_held`,
`kv_fragmentation_permille` (last tick) and `kv_fragmentation_avg_permille` (average over busy ticks).
`benchmarks/cube_bench_report.sh` measures the served path and the slice axis and names the fastest slice count;
results are in the [report](../reports/20261201-rubiks-cube-benchmarks.md).

### Desktop Sessions tab (RCR-13 part 1)

NEXUS Desktop has a **Runtime > Sessions** tab. Every 2 seconds it reads `/api/ps` through the proxy and shows, per
loaded model, one lane per scheduler slot (busy or free), the peak, finished, preempted and refused counts, injections,
and a KV page meter with fragmentation. `/api/ps` (`batching`) now also has `running` and `max_running`; the live
gauges (`running`, `kv_pages_used`, `kv_tokens_held`) return to 0 when the scheduler goes idle, while peaks and totals
stay. Models served without batching (or by Ollama) show a note instead of lanes. The parser (`claude-ui/src/lib/sessions.ts`)
accepts only finite non-negative numbers, caps the list at 64 rows and model names at 200 characters.

### Chats served at once (RCR-13 part 2)

`nexus-runtime serve --max-sessions N` (1 to 64) turns the batching scheduler on with N requests running together; it
overrides `NEXUS_BATCHING` / `NEXUS_BATCH_MAX_RUNNING` and is set once at start. NEXUS Desktop writes it from
Settings › Services › NEXUS runtime › **Chats served at once** (empty = no shared passes: chats run side by side, each with its own pass over the model). Before this, the desktop started
the runtime with no environment, so batching was never on from the app.

### Cube folding: early-exit drafts (RCR-8)

The model drafts its own next tokens with only its first layers and the shared LM head, then the full model checks
them. Accepted drafts are kept, the first wrong one is replaced by the full model's token, so the output is the
same as plain greedy decoding.

```bash
NEXUS_SPECULATIVE=early-exit NEXUS_SPEC_EXIT_LAYERS=22 NEXUS_SPEC_DRAFT=2 nexus-runtime serve ...
```

```rust
let spec = SpecOptions::early_exit(22, 2);   // exit layer (0 = 3/4 depth), tokens drafted per step (max 16)
```

- Used only for greedy decoding with repetition penalty 1 on models without SSM layers; other requests decode
  normally. With `NEXUS_SPEC_RECURRENT=1` a model with recurrent layers (Qwen3.5) does not draft by early exit either,
  because the state of those layers cannot be taken back: prompt lookup drafts instead, and the runtime says so once in
  its log. An exit layer outside `1..layers` is refused.
- The draft's KV entries for layers below the exit are removed before verification, so the cache holds only
  full-model results.
- Measured (64 greedy tokens, 4 vCPU): output identical in all 18 runs. Acceptance at the deepest exit: Qwen 2.5
  0.5B 0.87 (exit 22/24), Gemma 2 2B 0.57 (24/26), Granite 3 MoE 0.42 (22/24); half-depth exits accept almost
  nothing. **No speed gain yet**: best case Qwen 10.56 vs 12.72 tok/s plain, because checking a draft here costs
  as much as plain steps. It stays off by default. Reusing the draft's lower layers in verification was analysed and would at best break even on these models, because only deep exits are accepted; a gain needs early-exit-trained models or a GPU (see the plan).
- Evidence: [`2026-12-01_111818Z_runtime-cube_93bb610`](../../HistoryTest/runs/2026-12-01_111818Z_runtime-cube_93bb610/RUN.md).

### Narrow drafts (RCR-9)

`NEXUS_SPECULATIVE=width`: the draft comes from the same model with fewer attention heads, only the strongest
feed-forward neurons, and fewer pages of the cache. The full model checks every draft, so the text is the same as plain
greedy decoding. When too few drafts are accepted, the draft gets wider; at full width it stops drafting. Switches:
`NEXUS_SPEC_WIDTH_HEADS`, `NEXUS_SPEC_WIDTH_FFN`, `NEXUS_SPEC_WIDTH_PAGES`
([list](../configuration/environment-variables.md)). Code: `width_submodel.rs` and `draft_width` in `engine.rs`.

**It is slower, so nothing turns it on.** Cloud, 4 vCPU, 2026-12-26: Qwen2.5-0.5B ran at 0.39 to 0.76 times the speed of
plain decoding, and Qwen2.5-Coder-1.5B at 0.48 to 0.50 times, for every mix that proposed drafts. The text was
identical in every run ([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)). It is kept as a switch because a computer whose memory is the limit may differ.

### Models larger than memory: several chats share each read (RCR-7)

When a model does not fit in memory, every decode step reads its weights from the drive again. Chats that are served
together (`--max-sessions`) go through each layer in one pass, so they share that read. Qwen2.5-Coder-1.5B Q8_0 (1.9 GB)
with 1.2 GB of memory (Linux memory cgroup), cloud, 2026-12-26 ([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)):

| Chats at once | Read from the drive per token | Time per token |
|---|---|---|
| 1 | 1,565 MiB | 931 ms |
| 2 | 782 MiB | 478 ms |
| 4 | 391 MiB | 236 ms |

The numbers are the same, bit for bit, as without the memory limit. A mixture-of-experts model gains less, because chats
choose different experts: Granite 3.1 1B-A400M read 83 to 161 MiB per token in every case.

### Per-session adapters (RCR-5)

Each session can run with its own LoRA adapter over the one loaded base model. Sessions with different adapters,
or none, still share each batched pass over the base weights; only the small low-rank correction differs per item.

```rust
let ad = std::sync::Arc::new(LoraOverlay::from_nxu(&bytes, &base, &policy)?); // verified update
let s = engine.begin_session_with_adapter(prompt_ids, &params, SpecOptions::off(), ad.clone())?;
let req = engine.submit_batched_with_adapter(prompt_ids2, &params, ad)?;   // through the batching scheduler
state.set_adapter(Some(other));                                            // raw states (cube tiles, forward_batch)
```

- A session adapter replaces the engine-wide adapter (`set_adapter`) for that session only.
- `linear`, the batched kernel (`linear_batch`), the gated down projection and the LM head add each item's own
  correction; DeepSeek MLA merges the session adapter into `kv_b_proj` once per adapter digest and caches the
  merge (RCR-5 part 3, own 1 GiB budget; adapters without a `.nxu` digest are merged per token, uncached).
- Sessions with an adapter neither read from nor write to the prompt prefix cache.
- The batching scheduler re-attaches the adapter when a preempted request is recomputed.

**Per request over HTTP (RCR-5 part 2).** Each loaded model keeps a small library of verified updates (at most 16
adapters, 2 GiB of factors), keyed by the update digest (SHA-256 of the `.nxu`). A chat request names one:

```sh
curl -H "x-nexus-management-token: $TOKEN" http://127.0.0.1:11436/v1/nexus/adapters/library \
  -H 'Content-Type: application/json' \
  -d '{"model": "qwen2.5-0.5b", "path": "/abs/path/update.nxu"}'      # or "job_id" of a finished lora-train job
# {"ok": true, "update_id": "<64 hex>", "projections": 72, "bytes": 1769472}
curl http://127.0.0.1:11436/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model": "qwen2.5-0.5b", "nexus_adapter": "<64 hex>",
  "messages": [{"role": "user", "content": "hi"}]}'
```

- `GET /v1/nexus/adapters/library` lists each loaded model's adapters with their sizes; `POST
  /v1/nexus/adapters/library/remove` `{model, update_id}` removes one (running requests finish with it). These three
  are management routes (token, same-origin).
- The Ollama-shaped `/api/chat` and `/api/generate` take the same `nexus_adapter` field, streamed or not
  (RCR-5 part 3): `{"model": "qwen2.5-0.5b", "nexus_adapter": "<64 hex>", "messages": [...]}`. Run: [`2026-12-01_104002Z_runtime-cube_480e787`](../../HistoryTest/runs/2026-12-01_104002Z_runtime-cube_480e787/RUN.md) (1035 passed, 0 failed).
- An unknown `nexus_adapter` is refused with 400, never ignored. Other requests on the model are unaffected; the
  engine-wide adapter (`POST /v1/nexus/adapters`) still works as before.
- Inside the runtime the choice travels as a scoped request adapter (`adapter_library::RequestAdapterGuard`) that
  every session constructor and the batching submit path read, so streaming, pictures and injection all honour it.

### Batched path breadth (RCR-3 part 1)

`forward_batch` (batched serving, chunked prefill, cube tiles) now covers sparse MoE and the model variants:

- **MoE, expert-major.** The router runs for the whole batch; items are grouped by the experts they chose and
  each chosen expert's weights are read once for its group. Each item's expert outputs are summed in its own
  routing order, so logits and counters equal the token path bit for bit.
- **Variants.** Gemma 2/3/4 (post-norms, GeGLU, soft-caps, sliding windows, layer scale), Phi, Granite (embedding,
  attention, residual and logit scales) and biased MLPs run every step of the token path inside the batch.
- **Gate.** With the activation gate or adaptive expert count on, the FFN of each item runs the token block, so
  gated results no longer depend on whether a token arrived in a batch (before, batched prefill ignored the gate).

**Image blocks in slices (part 2).** `embeddings_block_layers(hidden, start_pos, state, bidirectional, range)`
runs an embedding block (an image's soft tokens) through one layer range, and `finish_embeddings_block` returns
the logits after the last range. Consecutive ranges equal one `forward_embeddings_block`, causal or bidirectional,
and leave the same state for the next token. Run: [`2026-12-01_102740Z_runtime-cube_3eebedb`](../../HistoryTest/runs/2026-12-01_102740Z_runtime-cube_3eebedb/RUN.md) (1028 passed, 0 failed).

```rust
let mut hidden = soft_tokens.clone();
for s in &plan_layer_slices(&engine, 4)? {
    engine.embeddings_block_layers(&mut hidden, pos, &mut state, true, s.layer_start..s.layer_end)?;
}
let logits = engine.finish_embeddings_block(&hidden, &mut state)?;
```

Real weights: Granite 3 MoE 1B, Gemma 2 2B and Qwen 2.5 0.5B give bit-identical logits batched and token by token.
Granite 3 MoE on 4 vCPU, serial vs batched pass: 7.0 vs 12.6 tok/s at 4 sessions, 7.3 vs 22.0 at 16 (3.0x).
Run: [`2026-12-01_101200Z_runtime-cube_de9d944`](../../HistoryTest/runs/2026-12-01_101200Z_runtime-cube_de9d944/RUN.md); full suite [`2026-12-01_101714Z_runtime-cube_de9d944`](../../HistoryTest/runs/2026-12-01_101714Z_runtime-cube_de9d944/RUN.md) (1017 passed, 0 failed).

### Measured on a real model (2026-11-30)

`examples/cube_bench.rs` decodes N sessions in three forms (each alone, one batched pass, sliced pipeline with one
worker thread per slice) and prints tokens/s and a SHA-256 of the generated ids. On Qwen 2.5 0.5B q8_0 (4 vCPU)
all forms gave the same ids; the batched pass was fastest (37.4 tok/s at 16 sessions, pipeline best 34.5, serial
14.1). Full table: [`roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md`](../roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md) section 3a.

Re-measured on the owner's 12-core PC (2026-12-01, Llama 3.2 1B q8_0): the batched pass stayed fastest at every
session count (52.5 tok/s at 32 sessions against 35.0 for the best pipeline and 9.8 serial), with identical ids.
Run: [`2026-12-01_093359Z_runtime-cube_cb207cb`](../../HistoryTest/runs/2026-12-01_093359Z_runtime-cube_cb207cb/RUN.md).

```sh
cargo build --release -p nexus-runtime --example cube_bench
./target/release/examples/cube_bench MODEL.nexus whole 8 16
NEXUS_MATVEC_THREADS=2 ./target/release/examples/cube_bench MODEL.nexus pipeline 8 16 4
benchmarks/cube_bench_matrix.sh MODEL.nexus
```

Arguments: model path, mode (`serial`, `whole`, `pipeline`), sessions 1..=64, tokens 1..=512, slices (pipeline,
default 4). `NEXUS_MATVEC_THREADS` sets row-sharding threads per matvec.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Out-of-range slice or forged `LayerSlice` reads past the layer table | Range checked against the model before use; fixed error message | CWE-125, CWE-20, NIST SI-10 |
| Batched MoE indexes outside the expert table or mixes items' outputs | Router choices checked against the router's rows; per-expert tensors looked up by role (fail closed on a missing one); one residual and adapter slot per item checked; per-item sums kept in routing order | CWE-129, CWE-125, CWE-20 |
| A safety-relevant setting (activation gate) silently ignored on batched prefill | Gate on: each item runs the token FFN block, tested equal to the token path | CWE-693 |
| A checkpoint grafted onto another model's session, or a branch writing into the original's KV | `rollback` refuses a checkpoint whose session belongs to another engine; KV pages are copy-on-write, so a fork or checkpoint never sees the other's later tokens | CWE-664, CWE-200 |
| A slice applied twice or skipped corrupts a session's KV cache | `cube_advance` accepts only the slice that starts where the tile stopped; `cube_finish` refuses an unfinished tile | CWE-664 |
| Bad ids, positions or state indices | Same validation as `forward_batch` in `cube_begin`, before any weight read | CWE-20, CWE-125 |
| Oversized requests | Tile capped at `MAX_BATCH_ITEMS`, plan at `MAX_LAYER_SLICES` (1024) and at the layer count | CWE-400, NIST SC-5 |
| Two writers on one session's state | States are passed by `&mut`; the borrow checker forbids concurrent writes; no `unsafe`, no raw pointers (the spec's `tensor_ptr` is a layer index into the verified mapping) | CWE-362 |
| Scheduler loses or double-runs a session | A session is in exactly one place; sessions crossing the last slice must be reported before the next tick; unknown or duplicate ids refused | CWE-664, CWE-20 |
| Unbounded sessions or queue | `max_sessions`, `max_queued` (both at most 4096) and `max_per_slice` caps; full queue refuses (back-pressure) | CWE-400, NIST SC-5 |
| Injected text forges turn markers (prompt injection) | `inject_user_turn` encodes content as ordinary text; markers come from the vocabulary by exact name; tested with fake `<\|im_end\|>` in content | CWE-74, OWASP LLM01 |
| Unbounded injection | Mailbox capped at 4096 tokens, context length checked, refused after the session ended | CWE-400, CWE-20 |
| Batched injection floods the scheduler or the shared KV pool | `Injector` checks size and vocabulary, at most 16 injections queued per request, injected tokens charged to the paged-KV ledger, a replay that no longer fits fails the request visibly | CWE-400, CWE-20, CWE-754 |
| Injection into another client's request | Only the `RunningRequest` returned to the submitter carries the `Injector`; request ids are generated, never taken from input | CWE-639 |
| Guessing or probing an HTTP session id | 128-bit id from the OS CSPRNG, sent only in that client's stream; format allow-listed; unknown, malformed and ended ids all answer the same 404; the entry is removed when the stream ends | CWE-330, CWE-639, CWE-204, CWE-613 |
| Flooding the inject route | At most 256 injectable streams, 32 KiB per injection, 16 queued per request, 4096 tokens per injection | CWE-400 |
| One session's adapter changes another session's output | The adapter lives on that session's `InferenceState` (shared read-only `Arc`); batched passes apply corrections per item; adapter sessions skip the shared prefix cache | Isolation, CWE-668 |
| Malformed adapter corrupts memory | Overlays are built only through `from_nxu` / `from_tensors` (shape-checked against the base, size-capped); lengths are checked again before the MLA merge; one adapter slot per batch item is checked | CWE-787, CWE-129, CWE-400 |
| Choosing an unverified or foreign adapter per request | Only updates verified against this exact base (signature, base digest, norm cap) can join the library, through management routes; requests can only name ids already in it; ids are format-checked | CWE-345, CWE-20, NIST AC-3 |
| A request's adapter leaking into a later request | The request scope is a guard restored on drop; adapter sessions skip the prefix cache; tested by a plain request after an adapter request | CWE-668 |
| Library exhausting memory | At most 16 adapters and 2 GiB of factors per model | CWE-400 |
| Harmful injected text | The same content gate as prompts (W5-F6) runs before tokenizing | OWASP LLM01 |
| Tampered weights | Unchanged: the payload SHA-256 is verified at load before any slice runs | CWE-345, NIST SI-7 |

## 4. How to use it

```rust
use nexus_runtime::{plan_layer_slices, BatchToken, InferenceState, NexusEngine};

let engine = NexusEngine::load("model.nexus", None)?;
let plan = plan_layer_slices(&engine, 4)?;            // 4 depth slices
let mut st = engine.new_state()?;
let mut refs: Vec<&mut InferenceState> = vec![&mut st];
let item = BatchToken { state: 0, token: 42, pos: 0, want_logits: true };
let mut tile = engine.cube_begin(&refs, &[item])?;
for s in &plan {
    engine.cube_advance(&mut refs, &mut tile, s)?;    // a mutation window sits between these calls
}
let logits = engine.cube_finish(&mut refs, tile)?;
```

There is no command-line flag, environment variable or server setting for slices: the server never runs a tile. A
program that wants them calls the functions above.

## 5. Dependencies

No new crates. Uses `nexus-ollama` (manifest, tensor sizes) and the existing engine. Dependency audit status is
unchanged by this feature.

## 6. Limitations and known risks

- No speed gain by itself (see the plan's honest notes); the scheduler and slice-swept serving bring the gains.
- The MLA merge cache holds at most 1 GiB; past it, a DeepSeek MLA session with its own adapter re-merges
  `kv_b_proj` per token (slower, same result). Merges of an adapter leave the cache when it leaves the library.
- The library lives in memory and is emptied when the model unloads or the runtime restarts.
- Over HTTP only the last injections of a running request can be undone (`POST /v1/nexus/sessions/{id}/undo`, at most
  8 undo points per request, see "Undo an injection while it runs"). Free checkpoints, rollback to any point and
  forks are a Rust session API. Each checkpoint holds its pages alive until it is dropped.
- The session id is a bearer capability: anyone who reads the stream can inject. The server's normal access rules
  (loopback by default, the P2P profile's allow-list, which does not include this route) still apply.
- Batched injection lands at the request's next step boundary as seen by the scheduler, which runs ahead of the
  caller's token callback; read `applied_at()` for the exact point.
- Expert-major MoE batching of a model read from the disk pays off only when the prompt is long enough. A prompt of 18
  tokens on the 671B model (96 GB of RAM) was slower in one pass than token by token, because 18 tokens share few
  experts. Since 2026-12-26 the runtime chooses by the length of the prompt ([how prompts are read](prompt-blocks.md),
  `BML-13`), so no switch is needed; `NEXUS_BATCHED_FORWARD=0` still goes back to one token at a time.
- Models with Mamba, Mamba-2 or other recurrent layers, Gemma 3n and models with GPU offload still run multi-item
  tiles item by item (no shared weight read). Dense, MoE, Gemma, Phi, Granite, DeepSeek MLA and Qwen3.5 (Gated
  DeltaNet) models batch.
- With the Neuro-Synaptic gate on, batched prefill runs the FFN token by token (each token picks its own kept
  inputs), so the gate costs the shared FFN read during prefill.
- A tile does not record which states it was started with; the caller must pass the same states in the same
  order to every call (indices are bounds-checked, identity is not).

## 7. Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `slice count must be 1..=N` | `n` is 0 or larger than the layer count | Use `1..=layers` |
| `slice a..b does not continue the tile at layer c` | Slices passed out of order, repeated or forged | Pass the plan's slices in order, once each |
| `tile stopped at layer c of L` | `cube_finish` before the last slice | Advance through every slice first |
| `InferenceState layer count does not match model manifest` | State made by another engine | Create states with this engine's `new_state` |

## 8. Test evidence

- Chats served at once (RCR-13 part 2, `tests/cube_sessions_flag.rs`): live [`2026-12-02_004849Z_runtime-cube_e087356`](../../HistoryTest/runs/2026-12-02_004849Z_runtime-cube_e087356/RUN.md); claude-ui [`2026-12-02_004901Z_claude-ui_e087356`](../../HistoryTest/runs/2026-12-02_004901Z_claude-ui_e087356/RUN.md) (225 passed, 0 failed); smoke [`2026-12-02_004912Z_claude-ui_e087356`](../../HistoryTest/runs/2026-12-02_004912Z_claude-ui_e087356/RUN.md) (225 passed, 0 failed); full runtime suite [`2026-12-02_004844Z_runtime-cube_e087356`](../../HistoryTest/runs/2026-12-02_004844Z_runtime-cube_e087356/RUN.md) (1115 passed, 0 failed).
- Desktop Sessions tab (RCR-13 part 1): live capture [`2026-12-01_161637Z_runtime-cube_76f0b7d`](../../HistoryTest/runs/2026-12-01_161637Z_runtime-cube_76f0b7d/RUN.md); claude-ui [`2026-12-01_161614Z_claude-ui_76f0b7d`](../../HistoryTest/runs/2026-12-01_161614Z_claude-ui_76f0b7d/RUN.md) (224 passed, 0 failed); smoke [`2026-12-01_161645Z_claude-ui_76f0b7d`](../../HistoryTest/runs/2026-12-01_161645Z_claude-ui_76f0b7d/RUN.md) (225 passed, 0 failed); full runtime suite [`2026-12-01_161610Z_runtime-cube_76f0b7d`](../../HistoryTest/runs/2026-12-01_161610Z_runtime-cube_76f0b7d/RUN.md) (1097 passed, 0 failed).
- KV telemetry, full runtime suite: [`2026-12-01_154408Z_runtime-cube_4187498`](../../HistoryTest/runs/2026-12-01_154408Z_runtime-cube_4187498/RUN.md) (1097 passed, 0 failed).
- Benchmarks (RCR-14): [report](../reports/20261201-rubiks-cube-benchmarks.md); cloud [`2026-12-01_153845Z_runtime-cube_a179ac3`](../../HistoryTest/runs/2026-12-01_153845Z_runtime-cube_a179ac3/RUN.md), PC [`2026-12-01_153100Z_runtime-cube_a179ac3`](../../HistoryTest/runs/2026-12-01_153100Z_runtime-cube_a179ac3/RUN.md).
- Undo (`tests/cube_undo.rs`: serial on dense, Mamba and hybrid; batched with siblings; dequeue, refusal, bound; HTTP 404s and undo URL; real Qwen 2.5 0.5B over HTTP): [`2026-12-01_150652Z_runtime-cube_0c08649`](../../HistoryTest/runs/2026-12-01_150652Z_runtime-cube_0c08649/RUN.md); full suite [`2026-12-01_150652Z_runtime-cube_0c08649-2`](../../HistoryTest/runs/2026-12-01_150652Z_runtime-cube_0c08649-2/RUN.md) (1062 passed, 0 failed); after merging main [`2026-12-01_151246Z_runtime-cube_e7aacc0`](../../HistoryTest/runs/2026-12-01_151246Z_runtime-cube_e7aacc0/RUN.md) (1067 passed, 0 failed).
- Cube folding (`tests/cube_folding.rs`: greedy output kept, SSM fallback, bad depth refused; real models): [`2026-12-01_111818Z_runtime-cube_93bb610`](../../HistoryTest/runs/2026-12-01_111818Z_runtime-cube_93bb610/RUN.md); full suite [`2026-12-01_111824Z_runtime-cube_93bb610`](../../HistoryTest/runs/2026-12-01_111824Z_runtime-cube_93bb610/RUN.md) (1051 passed, 0 failed); after rebase [`2026-12-01_144820Z_runtime-cube_82b4e9f`](../../HistoryTest/runs/2026-12-01_144820Z_runtime-cube_82b4e9f/RUN.md) (1056 passed, 0 failed).
- `crates/nexus-runtime/tests/cube_slices.rs` (4 tests): staggered sessions at every slice count bit-identical to
  `forward_token` for dense, MoE, Mamba and hybrid fixtures; multi-session tiles identical to `forward_batch`;
  misuse refused; plans cover all layers and bytes.
- Regression: `nexus-runtime` lib tests (730) and the `runtime_integration`, `mla_native`, `lora_native`,
  `embeddings_native`, `vision_native` suites pass with the refactored `forward_token` / `forward_batch`.
- `cube_sched.rs` unit tests (8) and `cube_scheduler_drives_sessions_to_the_same_greedy_output_as_serial_runs`: [`2026-11-30_224037Z_runtime-cube_e76d6c6`](../../HistoryTest/runs/2026-11-30_224037Z_runtime-cube_e76d6c6/RUN.md) (14 passed, 0 failed).
- Benchmark: [`2026-11-30_225412Z_runtime-cube_f12f56c`](../../HistoryTest/runs/2026-11-30_225412Z_runtime-cube_f12f56c/RUN.md) (real model, identical outputs in every mode).
- Adapter library and `nexus_adapter` (`chat_requests_choose_a_library_adapter`), full runtime suite:
  [`2026-12-01_094858Z_runtime-cube_bb23805`](../../HistoryTest/runs/2026-12-01_094858Z_runtime-cube_bb23805/RUN.md) (1010 passed, 0 failed); after rebase [`2026-12-01_095357Z_runtime-cube_8cbbcb2`](../../HistoryTest/runs/2026-12-01_095357Z_runtime-cube_8cbbcb2/RUN.md) (1011 passed, 0 failed); PC benchmark [`2026-12-01_093359Z_runtime-cube_cb207cb`](../../HistoryTest/runs/2026-12-01_093359Z_runtime-cube_cb207cb/RUN.md).
- Cancel (`batched_request_cancels_from_another_thread`) with lib, injection, adapter and serving tests:
  [`2026-12-01_020223Z_runtime-cube_89b4a7b`](../../HistoryTest/runs/2026-12-01_020223Z_runtime-cube_89b4a7b/RUN.md) (831 passed, 0 failed).
- Per-session adapters (`tests/cube_adapters.rs`: session vs engine-wide on dense and DeepSeek MLA, mixed batched pass,
  batching scheduler), full runtime suite: [`2026-11-30_235636Z_runtime-cube_d816b3c`](../../HistoryTest/runs/2026-11-30_235636Z_runtime-cube_d816b3c/RUN.md) (914 passed, 0 failed).
- HTTP route and injectable chat path (`tests/cube_inject_http.rs`, `chat_injectable_matches_across_paths_and_a_longer_prompt`), full runtime suite:
  [`2026-11-30_234000Z_runtime-cube_898c007`](../../HistoryTest/runs/2026-11-30_234000Z_runtime-cube_898c007/RUN.md) (905 passed, 0 failed, 6 ignored).
- Batched injection (equals serial, replay after preemption exercised, misuse refused) plus serving regression:
  [`2026-11-30_232343Z_runtime-cube_8dfe8b8`](../../HistoryTest/runs/2026-11-30_232343Z_runtime-cube_8dfe8b8/RUN.md) (70 passed, 0 failed, 3 ignored); after rebase with lib tests
  [`2026-11-30_232640Z_runtime-cube_ddd72b2`](../../HistoryTest/runs/2026-11-30_232640Z_runtime-cube_ddd72b2/RUN.md) (815 passed, 0 failed).
- Injection: `tests/cube_inject.rs` (3 tests), `tests/cube_inject_real.rs` (real Qwen 2.5 0.5B): [`2026-11-30_230537Z_runtime-cube_253d1b6`](../../HistoryTest/runs/2026-11-30_230537Z_runtime-cube_253d1b6/RUN.md) (823 passed, 0 failed, with regression).
- Archived runs: [`2026-11-30_223428Z_runtime-cube_088ac04`](../../HistoryTest/runs/2026-11-30_223428Z_runtime-cube_088ac04/RUN.md) (cube + integration suites, 80 passed, 0 failed, 3 skipped) and [`2026-11-30_223505Z_runtime-cube_088ac04`](../../HistoryTest/runs/2026-11-30_223505Z_runtime-cube_088ac04/RUN.md) (lib unit tests).
