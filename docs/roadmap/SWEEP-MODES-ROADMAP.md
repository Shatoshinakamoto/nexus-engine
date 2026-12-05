# Sweep modes and selective retrieval — roadmap and TODO

*Started 2026-11-30 from the owner's request for new "running methods on the sliced dynamic runtime" (sweep till
answered, sweep N cycles, incremental sweeps, more efficient sweep designs), a plan for better selective retrieval
(Mamba and other existing methods), and configurable retrieval modes in the runtime, the `.nxm` model format and the
desktop app. Feature page: [`features/sweep-modes.md`](../features/sweep-modes.md). Research and citations:
[`research/selective-retrieval-plan.md`](../research/selective-retrieval-plan.md).*

Status words: **Done** (built and tested, run archived), **Partial**, **Planned**, **Research** (needs an experiment
before it can be planned). A row is Done only with an archived `HistoryTest/` run.

## A. Sweep modes over data slices (native runtime)

| Id | Task | Status | Notes |
|---|---|---|---|
| SWP-01 | `full` mode: visit every slice in cycles, majority of grounded answers | Done | `sweep_exec.rs`; unit tests; cloud real run |
| SWP-02 | `cycles` mode: exactly N cycles | Done | |
| SWP-03 | `until_answered` mode with the grounded stop rule (verbatim evidence ≥ 12 chars in a shown slice) | Done | rule in the feature page §2 |
| SWP-04 | `incremental` mode: one cycle per call, state bound by SHA-256 to question and slices | Done | tamper tests |
| SWP-05 | BM25-ranked, sequential and stratified slice order | Done | |
| SWP-06 | Doubling window schedule | Done | EXP-SWP-06 measures it |
| SWP-07 | Confirm pass (self-consistency on the quoted slice) | Done | |
| SWP-08 | Carried notes between cycles (Chain-of-Agents style) | Done | 2 KiB cap |
| SWP-09 | Token-budget window fitting | Done | |
| SWP-10 | CLI `nexus-runtime sweep` | Done | [`commands/sweep.md`](../commands/sweep.md) |
| SWP-11 | `POST /v1/nexus/sweep/run` with content gate | Done | |
| SWP-12 | Fix MA-36: the planning cycler fabricated "Verified invariant" findings | Done | now records none |
| SWP-13 | Real-model benchmark: one-shot full audit vs full, cycles, until-answered (3 variants), incremental | Done | PC 26/28, no wrong stops (`HistoryTest/runs/2026-11-30_092102Z_runtime_9cc115a`); cloud 4/4 (`HistoryTest/runs/2026-11-30_093455Z_runtime_9cc115a`) |
| SWP-14 | Stream sweep progress (SSE per cycle) | Planned | |
| SWP-15 | Sweep a `.nxdataset` / document index directly (slices from the dataset ledger and `documents.rs`) | Planned | today the caller passes text or slices |
| SWP-16 | Sweep a codebase folder (slices per file / function, ids `path:line`) with path confinement | Planned | CWE-22 checks needed |
| SWP-17 | Parallel cycles across loaded engines or P2P peers (map step), then a merge step | Planned | builds on the batching scheduler |
| SWP-18 | Wire the governor's policies (`RandomStratifiedBucket`, `IncrementalRoundRobin`, ...) to real sweeps instead of slice numbers | Planned | the governor still plans only |

## B. Configurable retrieval (three levels)

| Id | Task | Status | Notes |
|---|---|---|---|
| SWP-C1 | Runtime level: `retrieval-settings.json`, `GET/POST /v1/nexus/retrieval/settings` (management), CLI `retrieval-settings`, `allow_model_defaults` switch | Done | [`configuration/retrieval-settings.md`](../configuration/retrieval-settings.md) |
| SWP-C2 | Model level: `retrieval` block in the `.nexus` manifest (and the `.nxm` embedded manifest); `retrieval-defaults` CLI with verified rewrite | Done | [`commands/retrieval-defaults.md`](../commands/retrieval-defaults.md) |
| SWP-C3 | Model level for `.nxm` v2.1 composites: `defaults.composite.retrieval` read by the runtime | Planned | needs the composite chat path |
| SWP-C4 | Request level and merge with per-field source report; `POST /v1/nexus/retrieval/resolve` | Done | |
| SWP-C5 | Desktop: Runtime → Retrieval settings card (sensitive action) and "Try a sweep" card | Done | `RuntimeRetrieval.tsx` |
| SWP-C6 | Desktop: per-model retrieval defaults editor in Model Workshop (calls `retrieval-defaults`) | Planned | needs a runtime route that writes a new model file under the models folder |
| SWP-C7 | Chat: "Answer from a document" mode that runs a sweep instead of one-shot chat | Planned | |
| SWP-C8 | `mode: auto` (Adaptive-RAG-style router choosing the mode per question) | Research | EXP needed |

## C. Smarter selective retrieval (research plan items)

| Id | Task | Status | Depends on |
|---|---|---|---|
| SWP-R2 | HyDE query expansion before ranking | Planned | — |
| SWP-R3 | Dense slice index (native embeddings) fused with BM25 by reciprocal rank | Planned | native embedding forward (native runtime thread) |
| SWP-R4 | RAPTOR-style two-level sweep (cluster summaries, then descend) | Planned | summary cache by content hash |
| SWP-R5 | Mamba/SSM state carry for incremental sweeps on hybrid models | Research | SSM state export/import in the engine; EXP-SWP-05 |
| SWP-R6 | Quest-style query-aware KV page selection | Research | paged KV per-page key bounds |
| SWP-R7 | Sampled k-way self-consistency vote | Planned | non-greedy sampling per cycle |
| SWP-R8 | Per-token log-probs in `GenerationResult`, then a confidence floor in the stop rule | Planned | engine change (coordinate with native runtime thread) |
| SWP-R9 | Automatic mode selection | Research | SWP-C8 |

## D. Weight-slice sweeps (need the native runtime)

| Id | Task | Status |
|---|---|---|
| SWP-W1 | CALM-style early exit with calibrated confidence | Research |
| SWP-W2 | LayerSkip early exit + self-speculative verification (for models trained with it) | Research |
| SWP-W3 | Mixture-of-Depths routing at inference (for MoD-trained models) | Research |
| SWP-W4 | MoE expert offloading with LRU cache, joined to `big_model.rs` sliced loading | Planned |
| SWP-W5 | Next-layer expert prefetch (pre-gating heuristic) | Research |

## E. Benchmarks and test runs

| Id | Task | Status |
|---|---|---|
| SWP-B1 | `tests/real/runtime/sweep_bench.py` (seeded planted-fact corpus, 7 configurations) | Done |
| SWP-B2 | Cloud run, Phi-4-mini Q4 | Done (1 question × 4 configs, 4/4, `HistoryTest/runs/2026-11-30_093455Z_runtime_9cc115a`) |
| SWP-B3 | PC run on A: with a larger local model (dual verification) | Done (Llama 3.1 8B q4_0, 4 × 7, 26/28, `HistoryTest/runs/2026-11-30_092102Z_runtime_9cc115a`) |
| SWP-B4 | Paraphrased questions (EXP-SWP-04) and two-hop questions (EXP-SWP-03) | Planned |
| SWP-B5 | Desktop end-to-end: Runtime → Retrieval "Try a sweep" against a real runtime (cloud Xvfb + PC) | Planned (queued with the desktop-on-native-runtime work) |
| SWP-B6 | Windows: pre-existing `voice_clone_worker::tests::the_arguments_hold_only_runtime_made_paths` fails on a path separator (`/s\\reference.wav`) | Done (2026-12-02: fixed `crates/nexus-runtime/src/voice_clone_worker.rs:272` + `#[cfg(unix)]`/`#[cfg(windows)]` symlink guard in `crates/nexus-runtime/src/image_produce.rs:659-664`; verified `4/4` pass on Windows in `HistoryTest/runs/2026-12-02_205324Z_runtime_4eb55d3`) |
