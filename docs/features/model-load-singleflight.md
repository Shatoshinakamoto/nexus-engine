# Model-load singleflight (`AR-01`)

Built 2026-12-06 from the Arena (arena.ai) research workspace `arena-nexus-engine` (roadmap experiment NX-01,
chapter 37 "P0 · one model load per model identity", chapter 42 stage B). Audit of all arena suggestions:
[arena-suggestions-audit](../research/arena-suggestions-audit.md).

## 1. Overview

When several requests ask for a model that is not loaded yet, the runtime used to let **each** of them read (and
for GGUF/safetensors, transcode) the whole model, then keep the first engine and drop the others. The result was
correct, but a burst of first requests could briefly hold several copies of a large model in memory. Now one request
loads the model and the others wait for it.

## 2. How it works

```mermaid
sequenceDiagram
  participant A as request A
  participant B as request B
  participant M as load turns (one per model name)
  participant C as engine cache
  A->>C: cached? no
  B->>C: cached? no
  A->>M: take turn "qwen"
  B->>M: wait for turn "qwen"
  A->>A: load (spawn_blocking)
  A->>C: insert engine
  A-->>M: release turn
  B->>M: turn granted
  B->>C: cached? yes -> same engine
```

- `RuntimeAppState::get_or_load_engine` (`crates/nexus-runtime/src/server.rs`): fast path reads the cache; on a miss
  it takes the model's **load turn** (`LoadTurn`, a per-name `tokio::sync::Mutex`), re-checks the cache, and only then
  loads (`load_engine_uncached`, the old body).
- The turn map holds only names that are loading right now: the last holder removes the entry when nobody else waits.
- No global lock is held during I/O; two different models still load at the same time.
- Counters: `load_flight_stats()` returns `(loads started, requests that reused another request's load)`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Memory exhaustion from a burst of first requests for one big model | at most one load per model at a time | CWE-400, NIST SC-6 |
| First-load race (two engines, two KV budgets) | turn + re-check under the turn; the old keep-first insert stays as a second guard | CWE-362 |
| Map growth from many random names | names are validated (`validate_model_name`) **before** a turn is taken; entries are removed when unused | CWE-22, CWE-400 |
| A failing load leaving waiters stuck | the turn is released in `Drop` on every path (return, error, cancelled request); waiters retry in turn | CWE-833 |

## 4. How to use it

Nothing to configure: it is always on. To see it work, send several first requests for the same model at once; the
log shows one load and all requests get answers from the same engine.

## 5. Dependencies

`tokio` (already a runtime dependency; `Mutex::lock_owned`). No new crate.

## 6. Limitations and known risks

- If the request that owns the turn is cancelled while the model is loading, its loaded engine is discarded and the
  next waiting request loads again. Loads stay one at a time (never two at once) but the work is repeated. Fix
  (`AR-01b`): run the load as a detached task, which needs the state as `Arc<Self>`.
- Failures are not cached: N waiting requests for a model that cannot load try one after the other.
- The key is the model **name**. A file replaced on disk under the same name is not detected here (unchanged from
  before); unloading/reloading follows the existing routes.

## 7. Troubleshooting

- Requests for a big model queue for a long time after start-up: that is the first load. `nexus-fit` and the load
  log show its progress; later requests are instant cache hits.

## 8. Test evidence

`crates/nexus-runtime/tests/load_singleflight.rs`: 24 concurrent first requests for two synthetic models give exactly
2 loads and one engine object per model; 8 concurrent requests for a missing model all get an error and are all
released; path-like names start no load. Run folder: see `docs/CHANGELOG.md` 2026-12-06 "Arena suggestions" entry.
