# Sweep modes and selective retrieval — roadmap and TODO

*Started 2026-11-30 from the owner's request for new "running methods on the sliced dynamic runtime" (sweep till
answered, sweep N cycles, incremental sweeps, more efficient sweep designs), a plan for better selective retrieval
(Mamba and other existing methods), and configurable retrieval modes in the runtime, the `.nxm` model format and the
desktop app. Feature page: [`features/sweep-modes.md`](../features/sweep-modes.md). Research and citations:
[`research/selective-retrieval-plan.md`](../research/selective-retrieval-plan.md).*

Status words: **Done** (built and tested, run archived), **Built (opt-in)** (built and tested, run archived, but
off by default until a real-model benchmark shows it helps, per the owner's benchmark rule of 2026-12-06),
**Partial**, **Planned**, **Research** (needs an experiment before it can be planned). A row is Done only with an
archived `HistoryTest/` run.

*2026-12-07 cloud pass (thread "Finish sweep modes roadmap"): rows SWP-14..18, C3, C6..C8, R2..R4, R7..R9, W4 and B4
moved; the code is in `sweep_plus.rs` (opt-in extras) and `sweep_sources.rs`, with the route test
`tests/sweep_routes_http.rs` and the desktop changes listed in the rows. Unit and route runs:
[`2026-12-07_212114Z_runtime-sweep_772f8d4`](../../HistoryTest/runs/2026-12-07_212114Z_runtime-sweep_772f8d4/RUN.md); real-model cloud run of B4: [`2026-12-07_220325Z_runtime-sweep-bench_772f8d4`](../../HistoryTest/runs/2026-12-07_220325Z_runtime-sweep-bench_772f8d4/RUN.md).
PC checks for the next full pass are in §F.*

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
| SWP-14 | Stream sweep progress (SSE per cycle) | Done | `POST /v1/nexus/sweep/stream`: one `cycle` event per cycle (gated before sending), then `done`; closing the stream stops the sweep after the current cycle (`run_sweep_observed`). Desktop still uses `/sweep/run` (the bridge has no SSE call for runtime actions) |
| SWP-15 | Sweep a `.nxdataset` / document index directly (slices from the dataset ledger and `documents.rs`) | Done | `source: {"document": id}` and `source: {"dataset": {"domain": ...}}` (`sweep_sources.rs`); ids `name#chunk` / row id |
| SWP-16 | Sweep a codebase folder (slices per file / function, ids `path:line`) with path confinement | Done | `source: {"folder": {"path": "<root>/<rel>"}}` only under `NEXUS_SWEEP_ROOTS` (deny by default), CLI `sweep --folder`; links never followed, `..` refused, size caps (CWE-22/59/400) |
| SWP-17 | Parallel cycles across loaded engines or P2P peers (map step), then a merge step | [x] Closed 2026-12-26 (built, opt-in; `map_merge_finds_the_answer_in_one_shard_and_votes`; the speed-up on the PC is P-SWP-3) | `extras.parallel` (2..=8 shards over loaded engines; `sweep_plus::map_merge`): round-robin over the ranked slices, majority merge. P2P peers as shards are not wired (they belong to the swarm thread); PC check P-SWP-3 measures the speed-up |
| SWP-18 | Wire the governor's policies (`RandomStratifiedBucket`, `IncrementalRoundRobin`, ...) to real sweeps instead of slice numbers | Done | `extras.policy`: every `SliceExecutionPolicy` maps to a real sweep (new seeded orders `random`, `hotspot`, `antithetic`); `adaptive_hybrid` uses the rule router |

## B. Configurable retrieval (three levels)

| Id | Task | Status | Notes |
|---|---|---|---|
| SWP-C1 | Runtime level: `retrieval-settings.json`, `GET/POST /v1/nexus/retrieval/settings` (management), CLI `retrieval-settings`, `allow_model_defaults` switch | Done | [`configuration/retrieval-settings.md`](../configuration/retrieval-settings.md) |
| SWP-C2 | Model level: `retrieval` block in the `.nexus` manifest (and the `.nxm` embedded manifest); `retrieval-defaults` CLI with verified rewrite | Done | [`commands/retrieval-defaults.md`](../commands/retrieval-defaults.md) |
| SWP-C3 | Model level for `.nxm` v2.1 composites: `defaults.composite.retrieval` read by the runtime | Done | read through the verified composite reader before the manifest's block (`model_defaults_from`: `composite` / `manifest`); in `/sweep/run`, `/retrieval/resolve` and the CLI |
| SWP-C4 | Request level and merge with per-field source report; `POST /v1/nexus/retrieval/resolve` | Done | |
| SWP-C5 | Desktop: Runtime → Retrieval settings card (sensitive action) and "Try a sweep" card | Done | `RuntimeRetrieval.tsx` |
| SWP-C6 | Desktop: per-model retrieval defaults editor in Model Workshop (calls `retrieval-defaults`) | Done | `POST /v1/nexus/retrieval/model-defaults` (management) writes a NEW `.nexus`; desktop action `retrievalModelDefaultsSet` (sensitive: confirmation + audit); card in Model Workshop › Retrieval defaults and on Runtime › Retrieval |
| SWP-C7 | Chat: "Answer from a document" mode that runs a sweep instead of one-shot chat | Done | Chat toolbar › Answer from a document (`components/DocumentAnswer.tsx`): sweeps a pasted or opened text file with a runtime model (rule router on) and adds the grounded answer with its quote to the chat; PC check P-SWP-5 clicks it |
| SWP-C8 | `mode: auto` (Adaptive-RAG-style router choosing the mode per question) | [x] Closed 2026-12-26 (built, opt-in; `auto_router_rules`) | `extras.auto`: deterministic rule router (tiny corpus → full; aggregation cue → full sequential; multi-hop cue → ranked doubling + notes + confirm; else ranked doubling); reasons shown in `resolved.router`. A learned router stays research (SWP-R9) |

## C. Smarter selective retrieval (research plan items)

| Id | Task | Status | Depends on |
|---|---|---|---|
| SWP-R2 | HyDE query expansion before ranking | [x] Closed 2026-12-26 (built, opt-in; `hyde_moves_the_answer_slice_forward_and_cannot_ground`) | —; `extras.expand: "hyde"`; the drafted passage only ranks, never grounds. Cloud B4 result in §8 of the feature page |
| SWP-R3 | Dense slice index (native embeddings) fused with BM25 by reciprocal rank | [x] Closed 2026-12-26 (built, opt-in; `dense_rrf_fuses_ranks`; larger set on the PC is P-SWP-2) | native embedding forward (done); `extras.embedding_model`: `embed_text` per slice, RRF k=60. Needs an embedding model; PC check P-SWP-2 |
| SWP-R4 | RAPTOR-style two-level sweep (cluster summaries, then descend) | [x] Closed 2026-12-26 (built, opt-in; `two_level_ranks_groups_and_caches_summaries`) | summary cache by content hash (done); `extras.two_level.group`: consecutive groups, model summaries cached by SHA-256 of the group text |
| SWP-R5 | Mamba/SSM state carry for incremental sweeps on hybrid models | [x] Closed 2026-12-26 (built, opt-in `carry_state`, for attention, Mamba and hybrid models: `sweep_exec.rs`, `a_carried_window_grows_restarts_and_keeps_the_answer`; measured: it reads 39% fewer prompt tokens than notes when sweeping in order and none fewer when ranked; 8 of 12 right both ways on Qwen2.5-Coder-1.5B, but 3 wrong stops instead of 1, so it stays opt-in; the Mamba hybrid Granite 4.0 H 1B reads 681 tokens instead of 1,155, but is too small to keep the answer format, [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)) | SSM state export/import in the engine; EXP-SWP-05 (design in the research plan §5.1; needs a real hybrid model, PC check P-SWP-6) |
| SWP-R6 | Quest-style query-aware KV page selection | [x] Closed 2026-12-26 (built, opt-in `NEXUS_KV_PAGE_SELECT`: `kv_page_select.rs`; at 25% of the pages 23 of 24 answers stay the same and decoding is 1.15 to 1.22x faster, [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md); [details](../features/kv-store.md#query-aware-page-selection-swp-r6)) | paged KV per-page key bounds; EXP-SWP-08 (research plan §5.1) |
| SWP-R7 | Sampled k-way self-consistency vote | [x] Closed 2026-12-26 (built, opt-in; `votes_need_a_strict_majority`) | non-greedy sampling per cycle (done); `extras.votes {k, temperature}`: seeded samples, strict majority or `NOT FOUND` |
| SWP-R8 | Per-token log-probs in `GenerationResult`, then a confidence floor in the stop rule | [x] Closed 2026-12-26 (built, opt-in; `confidence_floor_fails_closed`) | engine confidence report (done, arena L9); uses `GenerationResult.confidence.mean_top1`; `extras.min_confidence` withholds lower answers; fails closed with no figure |
| SWP-R9 | Automatic mode selection | [x] Closed 2026-12-12 (partial-row review): rule router shipped opt-in (SWP-C8). remaining work: PRC-63 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). | SWP-C8; rule router shipped opt-in (SWP-C8); a learned router needs labelled questions from the B4 runs first |
| SWP-R10 | Answer-relevance check on grounded evidence (two-hop bridge stops) | [x] Closed 2026-12-26 (built, opt-in, default off; `evidence_check_thresholds_reject_the_bridge_and_accept_the_answer`) (2026-12-10: `sweep_exec` rejects a reply whose cited slice does not support the answer on the BARE NLI hypothesis, with a 1-4 word substring path for entity answers, min 0.35 / max 0.30; the bridge names the wrong entity and is rejected, the gold kite and gold cat accept; measured on P-SWP-1 in `HistoryTest/runs/2026-12-10_232218Z_runtime_83ce968`) | SWP-B4 (the measurement it came from); on by default only when `evidence_check` is configured — the bench config `gate1_k3` enables it |

### SWP-R10 design note

The gate reads the **bare** hypothesis `This answers the question: <answer>` and, from the same NLI classify,
the bare entailment (floor) and the bare contradiction (cap). The question-prefixed form
`<question> Answer: <answer>` scores **0.7259 contradiction for the correct gold kite answer** under
MiniLM, so using it would reject a right answer. The bridge slice with the wrong entity "Mara Lind"
scores 0.2106 bare entailment / 0.3373 bare contradiction on the exact bench slice, above the 0.30 cap,
so it is rejected on both the floor and the cap. The cat gold with the 4-sentence bench slice scores
0.1265 / 0.0238: below the floor, accepted through the 1-4 word substring path, capped by the clean
contradiction. A pair containing the bridge is not used as a primary signal for this two-hop (the max
pair entailment measured is 0.3062 with the clause form, still below 0.35). The gate is opt-in: the
executor only runs it when an `evidence_check` model is loaded, and without one cycles carry
`evidence: null` and behave exactly as before. Honest bench result (2026-12-10): on the 2-question
bench the gate changed **no outcome** — the model's cycle-0 kite answer is a verbose restatement
(>8 words) that triggers the confirm pass with or without the gate, and the cat answers both ways;
the gate adds recorded rejection evidence and defense-in-depth for short answers.

## D. Weight-slice sweeps (need the native runtime)

| Id | Task | Status |
|---|---|---|
| SWP-W1 | CALM-style early exit with calibrated confidence | [x] Closed 2026-12-26 (measured, not built: the last layer's token is already decided below 3/4 of the depth for only 22% of tokens on SmolLM2-135M and 9% on Qwen2.5-0.5B, the bar was 90%; `layer_probe.rs`, [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)) |
| SWP-W2 | LayerSkip early exit + self-speculative verification (for models trained with it) | [x] Closed 2026-12-26 (`NEXUS_SPECULATIVE=early-exit` already drafts and verifies this way. A public LayerSkip-trained SmolLM2-135M was measured: at most 11% below 3/4 of the depth on general text, so there is nothing to gain, [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)) |
| SWP-W3 | Mixture-of-Depths routing at inference (for MoD-trained models) | Blocked (checked 2026-12-26): no public Mixture-of-Depths checkpoint exists to convert or test. Reopen when one is published |
| SWP-W4 | MoE expert offloading with LRU cache, joined to `big_model.rs` sliced loading | [x] Closed 2026-12-12 (partial-row review): hot-expert RAM copies are DRV-5 and cold experts NNS-9. remaining work: PRC-64 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: Partial (2026-12-07 review: RAM copies of hot experts are DRV-5 `NEXUS_HOT_EXPERT_CACHE`, cold experts NNS-9 elastic precision; copies are never evicted while loaded because references are handed out, so LRU eviction needs ref-counted handouts first) |
| SWP-W5 | Next-layer expert prefetch (pre-gating heuristic) | [x] Closed 2026-12-26 (built, opt-in `NEXUS_EXPERT_GUESS`; the guess holds 92.2% of the experts used on Granite 3.1 1B-A400M; in the cloud, with 800 MB of memory for a 1.42 GB model, it reads more and is 1.0 to 1.4x slower than the ordered reader alone, so it stays off, [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md); the 671B comparison is P-SWP-7) |

## E. Benchmarks and test runs

| Id | Task | Status |
|---|---|---|
| SWP-B1 | `tests/real/runtime/sweep_bench.py` (seeded planted-fact corpus, 7 configurations) | Done |
| SWP-B2 | Cloud run, Phi-4-mini Q4 | Done (1 question × 4 configs, 4/4, `HistoryTest/runs/2026-11-30_093455Z_runtime_9cc115a`) |
| SWP-B3 | PC run on A: with a larger local model (dual verification) | Done (Llama 3.1 8B q4_0, 4 × 7, 26/28, `HistoryTest/runs/2026-11-30_092102Z_runtime_9cc115a`) |
| SWP-B4 | Paraphrased questions (EXP-SWP-04) and two-hop questions (EXP-SWP-03) | Done (cloud, Qwen2.5 1.5B: `sweep_bench.py --set paraphrase|twohop` plus the extras configurations, run [`2026-12-07_220325Z_runtime-sweep-bench_772f8d4`](../../HistoryTest/runs/2026-12-07_220325Z_runtime-sweep-bench_772f8d4/RUN.md); no extra beat the baseline, so none is a default; two-hop showed bridge-fact stops, see SWP-R10; larger model on the PC: P-SWP-1) |
| SWP-B5 | Desktop end-to-end: Runtime → Retrieval "Try a sweep" against a real runtime (cloud Xvfb + PC) | Done (PC click-through 4/4 incl. "Try a sweep" on Gemma 4 E2B, `HistoryTest/runs/2026-12-07_114551Z_runtime-pc-pass_ec2e41a`; cloud HTTP route runs in the feature page §8; the 2026-12-07 additions are P-SWP-5) |
| SWP-B6 | Windows: pre-existing `voice_clone_worker::tests::the_arguments_hold_only_runtime_made_paths` fails on a path separator (`/s\\reference.wav`) | Done (2026-12-02: fixed `crates/nexus-runtime/src/voice_clone_worker.rs:272` + `#[cfg(unix)]`/`#[cfg(windows)]` symlink guard in `crates/nexus-runtime/src/image_produce.rs:659-664`; verified `4/4` pass on Windows in `HistoryTest/runs/2026-12-02_205324Z_runtime_4eb55d3`) |

## F. PC checks for the next full pass (added 2026-12-07)

The owner's rule (2026-12-07): no PC runs now; each needed check is listed here for the single full pass. All on the
A: drive, model files from LM Studio / Ollama as the long-runs note says.

| Id | Check | Rows it verifies |
|---|---|---|
| P-SWP-1 | `python3 -I tests/real/runtime/sweep_bench.py <nexus-runtime.exe> <Gemma 4 E2B or Llama 3.1 8B .nexus> --out A:\nexus-tests\sweep-b4-<date> --set paraphrase --configs until_ranked_k3,gate1_k3,auto_ranked,hyde_k3,two_level_k3,votes3_k3,floor06_k3`, then the same with `--set twohop` and `--set planted` (adds the gate-on config; the cloud 1.5B run showed the gate changes no outcome, so a larger model decides whether it should default on) | SWP-B4, R2, R4, R7, R8, C8, R10 (decide which extras become defaults) |
| P-SWP-2 | Same as P-SWP-1 with an embedding model and `extras.embedding_model` (HTTP bench `sweep_bench_http.py` through `/sweep/run`) | SWP-R3 |
| P-SWP-3 | `map_merge2_k3` vs `until_ranked_k3` on the real-document HTTP set; compare `total_ms` vs `serial_ms` | SWP-17 |
| P-SWP-4 | `curl -N` on `/v1/nexus/sweep/stream` with Gemma 4 E2B: cycle events arrive as cycles end; closing the client stops the run | SWP-14 |
| P-SWP-5 | Desktop click-through: Chat › Answer from a document (text file), Model Workshop › Retrieval defaults (writes a new model, confirmation shown), Runtime › Retrieval › Smarter retrieval | SWP-C6, C7, B5 |
| P-SWP-6 | Granite 4.0 H 1B or larger: `sweep_bench.py --configs until_ranked_k3,carry_ranked_k3,until_seq_k3,carry_seq_k3` with `--set planted` and `--set twohop` (EXP-SWP-05; cloud result in the row) | SWP-R5 |
| P-SWP-7 | DeepSeek 671B: next-layer prefetch A/B: `NEXUS_ORDERED_READER=1` against the same plus `NEXUS_EXPERT_GUESS=1`, 8 tokens each, same prompt, twice in alternating order | SWP-W5 |
