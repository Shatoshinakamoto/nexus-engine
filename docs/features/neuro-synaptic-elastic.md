# Elastic precision for MoE experts (NNS-9)

## 1. Overview

A Mixture-of-Experts model reads only a few experts per token, but all of them sit in memory. Elastic precision
(`crates/nexus-runtime/src/neuro_elastic.rs`) keeps the most used experts at full precision within a memory budget
and runs the rest from 4-bit copies, so resident memory follows the budget instead of the model size. Off by default.

## 2. How it works

- `NEXUS_NNS_ELASTIC=budget=<GiB>` (or `NexusEngine::set_elastic_budget(Some(bytes))`) splits the budget in half.
- Hot half: the most used routed experts (decayed use counts, rebuilt every 4,096 expert uses) run from the model
  file as stored (`Q8_0`).
- Cold half: other experts run from `Q4_0` copies built in RAM on first use (llama.cpp rounding), kept with LRU.
- Pages: when elastic precision starts, and when an expert leaves the hot set or gets a copy, its file pages are
  handed back to the OS (`madvise(MADV_DONTNEED)` on Linux/macOS; Windows relies on normal eviction).
- Only experts read from a file map are released. Experts held in RAM (transcoded at load by a direct GGUF or
  safetensors load) still run cold from copies but are never released, which would zero them.
- `elastic_stats()` reports hot and cold runs, copies built and evicted, copy bytes and released bytes.

Applies to experts stored as separate `Q8_0` tensors on the ungated path; with an `sffn` / `sdown` gate, or other
dtypes, experts run as before.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Bad setting | Strict grammar and range (0.001 to 4096 GiB); bad values leave it off with a warning; API refuses < 64 KiB | CWE-20 |
| Memory growth | Copies capped at half the budget (at most 64 GiB), LRU eviction | CWE-400, NIST SC-5 |
| Malformed weight bytes | Requantiser accepts whole `Q8_0` blocks only, checked arithmetic | CWE-125, CWE-190 |
| Unsafe memory advice | Only whole pages inside the engine's own read-only file mapping; dropped pages re-read from the file | CWE-119 |

## 4. How to use it

```bash
NEXUS_NNS_ELASTIC=budget=4 nexus-runtime serve --models-dir ./models
```

Measure on your model (one budget per process):

```bash
NEXUS_NNS_ELASTIC=budget=2 NEXUS_NNS_ELASTIC_MODEL=<moe.nexus> \
  cargo test --release -p nexus-runtime --test nns_moe real_moe_model_elastic_row -- --nocapture
```

## 5. Dependencies

No new crate: `libc` 0.2.191 (Unix `madvise`, already a dependency) and the kernels' `Q4_0` matvec.

## 6. Limitations and known risks

- Answers change slightly (4-bit cold experts; about 1 % perplexity on Granite 4 Tiny).
- Slower: copies are built on the CPU; when the cold experts do not fit their half, copies are rebuilt (2.1x slower at
  2 GiB on Granite).
- The load peak is unchanged: loading reads every page once.
- `Q4_K` models (the 671B) need a lower-bit copy format; not built yet.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Warning `NEXUS_NNS_ELASTIC: ...; elastic precision stays off` | Use `off` or `budget=<GiB>`. |
| `cold_runs` stays 0 | The budget holds every expert, or the experts are not `Q8_0`, or a gate is on. |
| Very slow decoding | Raise the budget until `copies_evicted` stops growing. |

## 8. Test evidence

- Granite 4.0 H Tiny: [`2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910`](../../HistoryTest/runs/2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910/RUN.md); plan section 7.17.
- Tests: [`2026-12-02_053700Z_runtime-nns_c0c1910`](../../HistoryTest/runs/2026-12-02_053700Z_runtime-nns_c0c1910/RUN.md) (903 passed).
