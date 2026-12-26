# One memory budget across loaded models (RTM-9)

Added 2026-12-07 ([runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md) `RTM-9`). On by default, with idle unload and a
low-memory rule, since 2026-12-26.

## 1. Overview

The runtime server used to keep every model it had loaded until it restarted, so NEXUS Desktop could fill the whole
RAM. Three rules now give the memory back. All are on by default, and an unloaded model loads again on its next use:

| Rule | What happens | Setting (default) |
|---|---|---|
| Shared budget | Loaded models share one budget. Before a model that does not fit is read, the least recently used idle models are unloaded | `NEXUS_RESIDENCY_BUDGET_MB` (60 % of the RAM) |
| Idle unload | A model that nobody uses is unloaded | `NEXUS_MODEL_IDLE_SECS` (1800 = 30 minutes) |
| Low memory | When the computer has little free RAM, whatever the reason, the least recently used model that was idle for 30 s is unloaded, one every 10 s, until there is room | `NEXUS_MODEL_FREE_FLOOR_MB` (1/16 of the RAM, from 1 to 4 GiB) |

A person can also eject a model at any time (Models > Loaded in the desktop, or `keep_alive: 0`).

## 2. How it works

```mermaid
flowchart LR
  R[request for model X] --> C{X loaded?}
  C -- yes --> T[mark X used] --> A[answer]
  C -- no --> B[unload LRU idle models if the estimate of X does not fit] --> L[read X once, AR-01 singleflight] --> P[plan again with X's own figure]
  P -- fits --> I[keep X] --> A
  P -- over --> E[unload LRU idle, unpinned models] --> Q{fits now?}
  Q -- yes --> I
  Q -- no, budget was set --> F[refuse X; nothing unloaded that was in use]
  Q -- no, default budget --> I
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
- **Default and set budget.** The default budget is soft: a single model that needs more than 60 % of the RAM still
  loads, alone, because it did before. A budget that you set is strict: the load is refused.
- **A model's private copy.** A GGUF file with tensors that the kernels cannot read in place gets a private copy in RAM.
  That copy may use only what the budget leaves, with the other loaded models counted
  (`crates/nexus-runtime/src/direct_load.rs`, `memory_estimate`). Before, every model could plan its copy as if it were alone.
- **Eject and unload** return after the memory is given back to the system (`memory_release::drop_and_trim`).
- **`GET /api/ps`** tells NEXUS clients, for each model, the names under which lists show it (`nexus_names`), its memory
  (`nexus_memory`), whether it is in use, and when it will be unloaded (`expires_at`); beside `models` it has the loaded
  image, music and speech engines (`nexus_components`) and the totals (`nexus_memory`). An eject answers
  `nexus_unloaded` and `nexus_in_use`.
- **Lists.** `GET /api/tags` and `GET /nexus/models` read a container file again only after it changed
  (`listing_cache.rs`). Before, every list read every `.nxm` file completely. Loading still verifies the file each time.
- "Idle" means no request holds the model: the cache owns the only handle.
- The decision is taken under the model cache's write lock (`crates/nexus-runtime/src/residency.rs`,
  `RuntimeAppState::load_engine_uncached`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Memory exhaustion from many loaded models | one total budget (on by default), idle unload and a low-memory rule; a set budget refuses instead of loading past it | CWE-400, CWE-770, NIST SC-5 |
| A typing mistake switches the limit off | an invalid value keeps the default; only `0` or `off` removes the budget | CWE-1188 |
| A changed file hides behind the list cache | the cache serves lists only; every load opens and verifies the file | CWE-345 |
| Unloading a model mid-answer | in-use models are never chosen; the load is refused instead | CWE-362 |
| Hostile environment values | budget range-checked; pin names allow-listed and capped at 64 | CWE-20, NIST SI-10 |
| Log injection / path leaks | log lines carry validated model names only | CWE-117, CWE-532 |

## 4. How to use it

```sh
NEXUS_RESIDENCY_BUDGET_MB=12000 NEXUS_RESIDENCY_PIN=qwen2.5-7b nexus-runtime serve --models-dir ./models
```

To keep every model until it is ejected, as before 2026-12-26: `NEXUS_RESIDENCY_BUDGET_MB=0 NEXUS_MODEL_IDLE_SECS=0
NEXUS_MODEL_FREE_FLOOR_MB=0`. For one model, load it with `nexus_ttl_secs: 0`: the idle rule then leaves it alone.

## 5. Dependencies

None added (std only).

## 6. Limitations and known risks

- The default budget is soft, so one model that is larger than the RAM still fills it. Set a budget to refuse it.
- A model that keeps answering is never unloaded, also under low memory.
- While a GGUF file is copied, the process holds the file's pages and the copy (measured: about 0.6 GB above the final
  size for a 0.5 GB file); the pages are released when the runtime is idle.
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
| models reload often | the budget is too small for the models you switch between, or they are idle for longer than `NEXUS_MODEL_IDLE_SECS` |
| log: `low memory (... MiB free ...): unloaded idle model` | the computer is short of RAM; close programs or lower `NEXUS_MODEL_FREE_FLOOR_MB` |

## 8. Test evidence

Measured 2026-12-26 on the release build (Linux, 4 cores; Qwen2.5 0.5B as one Q8_0 and two Q4_K_M files, all three used
once, idle release after 5 s, `GET /api/ps` every 2 s as the desktop does):

| Memory of the process | Before | After |
|---|---|---|
| after 12 s idle | 2,042 MiB | 1,312 MiB |
| after ejecting all | 539 MiB | 63 MiB |
| eject of `foo.nxm` under its listed name | answered "done", stayed loaded | unloaded |
| second model list with a 0.64 GB `.nxm` | 0.51 s | below 0.01 s |

- The same measurement on the final build with two models (one `.nxm`, one GGUF): 501 MiB before and 49 MiB after ejecting
  all, peak unchanged: [run](../../HistoryTest/runs/2026-12-26_141323Z_runtime-memory_e41fda3/RUN.md). E2E tiers 1-4 and
  the gateway check: [run](../../HistoryTest/runs/2026-12-26_141326Z_e2e-tiers_e41fda3/RUN.md). Whole Rust workspace and
  real-model tests: [run](../../HistoryTest/runs/2026-12-26_142123Z_rust-workspace_e41fda3/RUN.md). Desktop UI:
  [run](../../HistoryTest/runs/2026-12-26_142124Z_claude-ui_e41fda3/RUN.md).
- `cargo test -p nexus-runtime --test loaded_models_memory` (4), `--test residency_budget`, `--test nti34_model_ttl`.

- `cargo test --release -p nexus-runtime --lib residency` (6) and `--test residency_budget` (3):
  [run](../../HistoryTest/runs/2026-12-07_220732Z_runtime-residency_e24cdee/RUN.md).
