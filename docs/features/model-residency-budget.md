# One memory budget across loaded models (RTM-9)

Added 2026-12-07 ([runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md) `RTM-9`).

## 1. Overview

The runtime server keeps every model it has loaded until it restarts. Switching between several models in the
desktop or through the API could therefore grow memory without limit. With `NEXUS_RESIDENCY_BUDGET_MB` set, all
loaded models share one budget: models that fit together stay loaded and answer alternately with no reload, and
a new model that would not fit first unloads the least recently used model that is idle and not pinned.

## 2. How it works

```mermaid
flowchart LR
  R[request for model X] --> C{X loaded?}
  C -- yes --> T[mark X used] --> A[answer]
  C -- no --> L[load X once (AR-01 singleflight)] --> P[plan: sum of loaded estimates + X vs budget]
  P -- fits --> I[keep X] --> A
  P -- over --> E[unload LRU idle, unpinned models] --> Q{fits now?}
  Q -- yes --> I
  Q -- no --> F[refuse X; nothing unloaded that was in use]
```

- Sizes are each engine's own estimate (`tier_plan().estimated_ram_footprint_bytes`).
- "Idle" means no request holds the model: the cache owns the only handle.
- The decision is taken under the model cache's write lock (`crates/nexus-runtime/src/residency.rs`,
  `RuntimeAppState::load_engine_uncached`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Memory exhaustion from many loaded models | one total budget; refuse instead of loading past it | CWE-400, CWE-770, NIST SC-5 |
| Unloading a model mid-answer | in-use models are never chosen; the load is refused instead | CWE-362 |
| Hostile environment values | budget range-checked; pin names allow-listed and capped at 64 | CWE-20, NIST SI-10 |
| Log injection / path leaks | log lines carry validated model names only | CWE-117, CWE-532 |

## 4. How to use it

```sh
NEXUS_RESIDENCY_BUDGET_MB=12000 NEXUS_RESIDENCY_PIN=qwen2.5-7b nexus-runtime serve --models-dir ./models
```

Unset (the default) keeps the old behaviour: no budget, nothing unloaded.

## 5. Dependencies

None added (std only).

## 6. Limitations and known risks

- The new model is loaded before the plan runs, so the peak briefly holds old + new (models are memory-mapped, so
  most of the new model is not yet resident). A pre-load estimate from the file size is a follow-up.
- Estimates, not measured RSS: the PC check compares them with real resident memory.
- With continuous batching a scheduler may hold an extra handle, so such a model counts as "in use".

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `model needs ~N MiB but the residency budget is M MiB ...` | raise the budget, unpin a model, or wait for running answers to finish |
| models reload often | the budget is too small for the models you switch between |

## 8. Test evidence

- `cargo test --release -p nexus-runtime --lib residency` (6) and `--test residency_budget` (3):
  [run](../../HistoryTest/runs/2026-12-07_220732Z_runtime-residency_e24cdee/RUN.md).
