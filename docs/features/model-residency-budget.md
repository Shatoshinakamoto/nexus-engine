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
  C -- no --> L[load X once, AR-01 singleflight] --> P[plan: sum of loaded estimates + X vs budget]
  P -- fits --> I[keep X] --> A
  P -- over --> E[unload LRU idle, unpinned models] --> Q{fits now?}
  Q -- yes --> I
  Q -- no --> F[refuse X; nothing unloaded that was in use]
```

- Sizes are each engine's own estimate (`tier_plan().estimated_ram_footprint_bytes`).
  - **What the estimate counts (PRC-46 / PRC-46b / PRC-46d, 2026-12-21):** every weight byte resident
    in host RAM — shared/embedding bytes, pinned private layers, and the mmap'd (`StreamedMmap`) weight
    pages that sit in the file-backed page cache while the model runs — i.e. the **full on-disk weight
    set** (`disk_footprint`), plus one streamed layer's decode scratch, **plus a per-model private
    working-set allowance** of `max(160 MiB, disk/5)` (PRC-46d). That allowance covers the anonymous
    (non-file-backed) memory a loaded model holds above its weights: the KV-cache baseline,
    activation/compute scratch, the quantiser's buffers, allocator overhead and the process's share.
    The PC pass measured it at ~95 MiB (Qwen2.5 0.5B) and ~147 MiB (Qwen3.5 0.8B); without it two
    models that each individually fit a 1500 MB budget both stayed admitted while the combined RSS ran
    ~105 MiB over. A large KV-cache from a long active context is still bounded separately
    (`recommended_kv_cache_budget_bytes`); the allowance is the per-model baseline, not the full KV.
    - The original estimate counted only the pinned private copy, which under-counted a mostly-streamed
      small model roughly tenfold (a 642 MB model at ~275 MiB vs ~734 MiB resident) and let the budget
      evict nothing (PRC-46).
    - A first fix then subtracted the GPU-assigned bytes (`disk_footprint − GPU-resident`). **That was
      wrong (PRC-46b):** the `LayerResidency::GpuCompute` tier the planner assigns is *advisory compute*
      placement, not storage relocation. Real GPU execution is gated behind an `ExecutionGate` that
      defaults closed (owner consent + parity proof + per-device safety; `placement_executor.rs`), and
      even under a satisfied gate the Q8 matvec offload keeps the authoritative weight copy host-resident.
      So on a host that merely *has* a GPU but executes on CPU (`gpu_q8_matvecs == 0`) the subtract
      under-counted straight back to the old numbers. The estimate therefore does **not** subtract
      advisory GPU bytes; GPU presence does not change the resident footprint.
    - File-backed pages are reclaimable by the kernel, so the figure is a conservative upper bound — the
      safe direction for a budget whose job is to prevent memory pressure.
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
- Estimates, not measured RSS: the PC checks (PRC-46 / PRC-46b / PRC-46c, re-verify at 1500 MB = PRC-46e)
  compare them with real resident memory. The estimate tracks measured RSS closely: the weight set is the
  mmap'd/file-backed bytes and the `max(160 MiB, disk/5)` allowance (PRC-46d) covers the private working set.
  The private allowance is a conservative heuristic from small-model measurements; a model with unusually
  large buffers or a long pinned KV-cache could still exceed it, so `NEXUS_RESIDENCY_BUDGET_MB` should keep
  headroom below physical RAM rather than be set to the exact total.
- GPU offload is not modelled as a residency reduction: if/when gated GPU execution is wired so that weights
  genuinely leave host RAM (rather than the current transient Q8 upload), this estimate should subtract only the
  bytes actually relocated, under the same `ExecutionGate` that authorises the execution.
- With continuous batching a scheduler may hold an extra handle, so such a model counts as "in use".

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `model needs ~N MiB but the residency budget is M MiB ...` | raise the budget, unpin a model, or wait for running answers to finish |
| models reload often | the budget is too small for the models you switch between |

## 8. Test evidence

- `cargo test --release -p nexus-runtime --lib residency` (6) and `--test residency_budget` (3):
  [run](../../HistoryTest/runs/2026-12-07_220732Z_runtime-residency_e24cdee/RUN.md).
