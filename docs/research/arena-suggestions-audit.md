# Arena research suggestions: what NEXUS already has, what was missing, what was built (AR ids)

**Date:** 2026-12-06. **Source reviewed:** `Shatoshinakamoto/arena-nexus-engine` at `8b2e3b1` (main), folder
`nexus-engine/` (chapters 01-53, README revision 32, 38 tools, 49 compression modules, 40 test files), plus the
headline lists of `P2P-AI/` and `nexus-develop/`. **Engine reviewed:** `nexus-engine` main at `81033409` (code,
`docs/`, `docs/roadmap/*`, and the project notes for the runtime-methods, native-runtime and universal-roadmap
threads).

**Credit:** every suggestion below comes from the Arena (arena.ai) research workspace `arena-nexus-engine`; see
[`CREDITS.md`](../../CREDITS.md) §1. Where code here implements one of them, its header carries an `Attribution:` line.

**How to read the status column.** `done` means code on main does what the suggestion asks, with a test.
`partial` names what exists and what part is still missing. `gap` means nothing on main does it. `not adopted`
means the arena chapters themselves concluded it should not be built (kept here so nobody re-opens it by accident).
Each gap that this pass built has an `AR-` id; the remaining gaps have `AR-` ids too so a later thread can pick them up.

## 1. What was built in this pass (2026-12-06)

| AR id | Arena suggestion | What is on main now | Evidence |
|---|---|---|---|
| `AR-01` | NX-01 / ch.37 P0 / ch.42 stage B: one model load per model identity (singleflight) | `RuntimeAppState::get_or_load_engine` takes a per-model load turn; concurrent first requests wait for one load, different models still load in parallel, failures release every waiter, the turn map cleans itself. Counters `load_flight_stats()`. Page: [model-load-singleflight](../features/model-load-singleflight.md) | `crates/nexus-runtime/tests/load_singleflight.rs` (24 concurrent requests, 2 models: exactly 2 loads; 8 failing callers all released) |
| `AR-02` | ch.53 patch B: late completed-prefix lookup for an untouched session (+ part of patch A counters) | `GenSession::prefill` rechecks the prefix cache once before the first prompt token when the session missed at creation; new `late_hits` counter in `PrefixCacheStats` (`/api/ps`). Same gates as the normal lookup (no SSM, no adapter, no pictures, no injection, nothing processed). | `late_prefix_lookup_attaches_pages_filled_after_session_creation` in `tests/runtime_integration.rs`: two cold sessions start together, the second reuses 64 tokens and its tokens equal a cold run |
| `AR-C1` | ch.38 §7 + ch.42 stage E: "the next gate is trained-weight evidence" | Entropy probe and full benchmarks on real checkpoints (Qwen2.5-0.5B BF16, SmolLM2-135M BF16/F16/Q8_0/Q4_K_M, stories15M F32/Q8_0/Q4_0). | [weightpack feature page](../features/weightpack.md) §8 and the HistoryTest runs linked there |
| `AR-C2` | ch.36-41 field-split exact codec (NXMW/NXME), ch.43 verified tiles, ch.37 P1 "exact compressed-weight provider" (storage half) | New opt-in crate `crates/nexus-weightpack` + CLI `nexus-weightpack`: native Rust NXWP v1, field-split + 4-lane rANS for BF16/F16/F32/Q8_0/Q4_0, DEFLATE for headers, 1 MiB seekable tiles each with SHA-256, whole-file SHA-256, streaming (no 64 MiB cap), multi-threaded, `read_range` decodes only the tiles it needs. | Same size as the arena NXME on identical real bytes (slightly smaller), roughly 1000x faster; see the feature page |
| `AR-C5` | ch.33-35 Hybrid+ dedup; ch.39-41 NXMC mantissa-given-exponent | Three NXWP additions: duplicate tiles stored once as 4-byte references (`ref`); a repetition probe that lets typed tiles with repeated blocks fall back to DEFLATE; archival mode `--min-gain 0` adds `bf16c`, arena's conditional-mantissa idea done natively. | stories15M F32 0.826 -> 0.515, Q8_0 0.555 -> 0.386 (both now beat zstd-19 and xz-6); `bf16c` 7,007,730 B vs arena NXMC 7,009,143 B on the same slice in 0.1 s instead of 791 s. Test `duplicate_tiles_become_references_and_restore_exactly`, `repeated_quant_blocks_take_the_deflate_fallback` |
| `AR-C6` | lab L11a (R5 base + delta), cross-file reuse | `nexus-weightpack pack --base`: a fine-tune stored as XOR against its base in a version-2 container that records the base SHA-256. | SmolLM2-135M instruct 178.6 MB -> 141.2 MB (-21%), byte-exact; runs 104110Z, 104400Z; test `delta_against_base_roundtrips_is_smaller_and_needs_the_right_base` |
| `AR-C3` | ch.37 cost gate `C/B + U/D < U/B` | Computed from measured decode throughput `D` and ratio on this host for several disk speeds `B`; documented, not wired into Auto yet. | [weightpack](../features/weightpack.md) §8 |

## 2. Roadmap experiments NX-01..NX-14 (arena chapter 08)

| Arena id | Suggestion | Status on nexus-engine main | Where / next |
|---|---|---|---|
| NX-01 | Per-identity single-flight model load | **done** (`AR-01`, this pass) | `server.rs` `get_or_load_engine`. Open: a cancelled owner discards its result and the next waiter reloads (sequential, never concurrent); moving the load into a detached task needs `Arc<Self>` (`AR-01b`). |
| NX-02 | Scratch/page views, no GQA allocation | **not adopted after measuring** (`AR-03`, 2026-12-06: allocations ~4 us per token, ~0.01% of a step) | Per attention layer per token there are 4 heap allocations: `KvLayerCache::page_slices` (two `Vec<&[f32]>`), one `scores` vector per call in `gqa_attention_step_paged_ext` (shared by all heads) and `attn_out`. Expected gain is small next to the dot products; arena's gate: zero steady-state allocations, bit-identical output, <2% p95 regression. |
| NX-03 | KV-group/head sharding on the pool | **done** (`AR-04`, via LAT-1/LAT-11) | One decode step splits attention by query head over the matvec pool (LAT-1, f32; 2026-12-06 also f16/int8c pages), and prompt attention shards by KV-head group x item (LAT-11). Bit-identical. |
| NX-04 | Tiled online softmax | **gap, low priority** (`AR-05`) | Two-pass kernel only. Arena ch.47 shows online rescaling is not byte-identical to binary64 reduction (45/60 cases), so only as an opt-in numerical mode. |
| NX-05 | Fused multi-input low-bit kernel | **done** | RTM-5/RTM-7 (2026-12-05): `fast_kernels.rs`, batched multi kernel in `matvec_tensor_batch` (batch of 8 costs 1.63x one step). See [runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md). |
| NX-06 | Unique byte ledger across all memory owners | **measured, not built** (`AR-06`) | KV-budgeted batching scheduler and `shared_page_count()` exist; prefixes, linger store, checkpoints and pending loads are not charged in one ledger. 2026-12-06: with 8 requests sharing a 1.4K-token prompt the scheduler charges 712 pages for 110 unique (6.5x, run `210321Z`). That costs time only when the budget binds: 2.76 s vs 2.35 s for the batch at `NEXUS_BATCH_KV_TOKENS=8192`, no effect at the default 65,536 (run `210417Z`). Not built under the build-only-winners rule; revisit if the budget becomes memory-derived. |
| NX-07 | SWA ring / page reclamation | **done, opt-in** (`AR-07`) | `NEXUS_KV_SWA_RECLAIM=1` frees pages older than window + 64 tokens, bit-identical; Gemma 4 E2B -41% KV at 1.4K tokens, same tokens (run `213732Z`). Undo support: rewinds within 64 tokens work, deeper ones fail closed. |
| NX-08 | FP16/int8 KV | **done (opt-in)** | 2026-12-06: `NEXUS_KV_DTYPE=f16|int8c` (RTM-8, AR-21), [kv-store](../features/kv-store.md). AR-21b done: attention reads f16/int8 pages in place (long-prompt decode 0.79-1.03x of f32). |
| NX-09 | Measured Auto on held-out traces | **partial** | `hardware.rs` (analytical), `auto_tune.rs`, `nexus-fit` predict-then-confirm (RTM-D1). Arena's evidence sidecar (`schemas/runtime-evidence-v0`) is not adopted (`AR-08`). |
| NX-10 | Versioned, acknowledged injection | **done** | Mid-prompt injection plan MPI/MPX (merged 2026-12-01..05): versioned mailbox, rewind/branch, compaction, authors. |
| NX-11 | Small-model task capsules | **partial** | Sweep modes (incremental / till answered), Develop board and `nexus-develop` MCP; no hidden-test capsule evaluation yet. |
| NX-12 | Conservative page bounds to skip attention work | **gap, P3** (`AR-09`) | Arena itself warns bounds may be too loose; only after AR-03/AR-05. |
| NX-13 | Adaptive draft depth / auto-disable | **done** (`AR-10`, 2026-12-06) | Sessions stop drafting after 24 proposed tokens with <15% accepted; early-exit 0.21-0.51x -> 0.86-0.92x of plain speed. Adaptive depth itself not built. |
| NX-14 | Bounded admission / thermal control | **partial** | Fourth-mode thermal safeguards and GPU safety rules; the serving admission queue is not thermal-aware. |

## 3. Current-main backlog (arena chapter 37) and later chapters (42-53)

| Chapter | Suggestion | Status | Notes / AR id |
|---|---|---|---|
| 37 P0 | Benchmark provenance and claim separation | **done** | `scripts/benchmark-native.py` hashes runtime and models and records integrity; HistoryTest + `bench_archive.py` keep runs. `AR-11` done 2026-12-07: every benchmark archive entry carries `provenance` = measured, simulated or imported (`bench_archive.py add --provenance`). |
| 37 P1 | Allocation-light persistent matvec dispatch | **measured, not built** (`AR-12`) | Kernel work done (RTM); spin-pool dispatch costs 1.0-1.7 us per call, of which the per-call slot allocations are about 50 ns (3-5%). At about 250 dispatches per token that is about 12 us of a ~10.6 ms SmolLM2 decode step (0.1%), so removing them is not worth the change (run `2026-12-07_062810Z_ar12-dispatch_50a51ca`, `examples/ar12_dispatch_bench.rs`). |
| 37 P1 | Exact compressed-weight provider with pinned tile leases | **partial** (`AR-C2` storage half; `AR-C4` gate fails here) | Tiles + per-tile SHA-256 + `Reader::read_range` exist; the runtime lease (`acquire(tensor, rows) -> immutable lease`) is not wired, by design, until the cost gate passes on a real host (`AR-C4`). 2026-12-06 cloud host: uncached disk 1.8-2.1 GB/s, NXWP decode 460 MB/s at ratio 0.663, so packed loading pays only below ~155 MB/s; the gate fails by about 12x (run `210526Z`). |
| 37 P1 | Workload-sensitive prefetch and cohort admission | **partial** | Prefetch is opt-in and tokenwise is the default for big models (matches arena's evidence that prefetch regressed TTFT 346 s -> 472 s). Credit-based lookahead not built (`AR-13`). |
| 37 P2 | Backend loading + canonical manifests | **partial** | UNX composite manifests and `capability_status.rs` exist. |
| 42 C | Scan-resistant pinned cache for out-of-core sweeps | **gap, PC pass** (`AR-14`) | Relies on OS page cache / mmap; needs a model larger than RAM to measure (section 6a). |
| 42 F | GPU streaming with fences | **separate plan** | Multi-device compute plan (MDC) + GPU safety rules; must never disturb the display. |
| 44 | SQLite as control plane, files as payload | **partial** | `nexus-store` SQLite; weights stay in files. Matches arena's decision (no SQL BLOB weights). |
| 45 | Verifier-guided offline search of schedules | **gap, research** | Arena's C lab only. |
| 46 | Causal replay with revision guards | **partial** | MPX rewind/branch/checkpoints; no revision-guarded replay of tool receipts (`AR-15`). |
| 47 A | Evidence sidecar for Auto | **gap** (`AR-08`) | |
| 48 | Budgeted checkpoint retention | **partial** | Linger store (MPX-10) is bounded; no branch-aware budget. |
| 49 | COW-aware admission (predict copy-on-write) | **partial** | COW pages exist (prefix cache test proves sharing); admission does not predict COW (`AR-16`). |
| 50 | Completion fences, multi-pool reservation | **gap** (`AR-17`) | GPU path is one synchronous tensor at a time, so not urgent. |
| 51 | Global prefill budget per scheduler tick | **done, opt-in** (`AR-18`, `NEXUS_BATCH_PREFILL_BUDGET`; streamed answer 71 s -> 41 s during a 4-prompt burst) | `serving.rs` gives every prefilling session its own `prefill_chunk` per tick; no global budget or fairness debt. |
| 52 | Paired calibration with frozen confirmation | **built 2026-12-07** (`AR-19`, in `RTM-3`: `fit_recommend.rs`, `nexus-fit --confirm`) | Bench discipline for Auto; ties into RTM-D1. |
| 53 A | Prefix instrumentation | **done** (`AR-02`, `AR-20`) | Cold overlaps, duplicate fills, time-to-ready and flight waits in `/api/ps`. |
| 53 B | Late lookup for an untouched session | **done** (`AR-02`) | |
| 53 C/D | Frontend prefix preparation; in-flight prefix dependency | **done** as D (`AR-20`, 2026-12-07) | Patch A counters showed 7 of 8 burst requests duplicating the prefix; flights (followers wait for an earlier fill, bounded) made the 8-request burst 6.3-6.7x faster (85-88 s -> 13-14 s), equal to a warm cache. C (frontend hint) not needed: D needs no client change. |

## 4. Compression chapters (11-41)

| Chapters | Idea | Status | Why |
|---|---|---|---|
| 14-17 | NXLC seekable block codec, 16/32/64-character physical recipes | **not adopted** | Recipes only describe zero or periodic data; NXWP covers seekable tiles for model files. |
| 21-32 | Russian-doll nesting, requested target sizes, VRF/blockchain/ledger recovery, pass counts | **not adopted** | Arena's own result: arbitrary data cannot be made to fit an arbitrary size; the extra recovery information is counted, not removed. |
| 33-35 | Format-aware layers, Hybrid/Hybrid+ (dedup, filters) | **done** (`AR-C5`) | Exact duplicate tiles become references; typed tiles with repeated blocks try DEFLATE. Cross-file dedup (model families sharing tensors) is still open. |
| 36-38 | NXMW/NXME field splitting + rANS | **done, improved** (`AR-C2`) | Native, streaming, seekable, tile-hashed; measured on real weights. |
| 39-41 | NXMC / multi-anchor / adaptive rank-1..3 exact prediction | **rank predictors not adopted; mantissa-given-exponent adopted as archival mode** (`bf16c`) | On real trained matrices the rank predictors were never selected and context gain is at most about 0.05 bit per weight. The only real win, conditioning the mantissa on the exponent (about 0.4%), is now `--min-gain 0`. |

## 5. P2P-AI and nexus-develop folders of the arena repo

These target other repositories and are owned by other threads: P2P-AI chapters 01-08 by the P2P-AI restructure
thread (NR ids; RTM-19 fit cards), `nexus-develop/` by the Develop tab thread (DEV ids). Not re-audited here.

## 6. Suggested order for the remaining gaps

The full idea list, including the brainstorm corpus and the 2026-12-06 lab tests, is in
[arena-ideas-catalog](arena-ideas-catalog.md). The lab added `AR-21`: int8 KV with centered keys (L5c) after
RTM-8 FP16 KV (L5a, measured lossless).

1. `AR-03` scratch reuse in attention (small, exact, measurable) and `AR-18` global prefill budget (opt-in).
2. `AR-06` one byte ledger: measured 2026-12-06, gain only when the KV budget binds (see NX-06 row); not built.
   `AR-07` SWA page reclamation done (opt-in); RTM-8 f16 KV is done (now 0.93-0.97x of `f32` on long prompts).
3. `AR-C4` a weight provider that leases NXWP tiles: gate fails on the cloud host (NVMe-class disk). Only worth
   building for a host with a disk or network under ~155 MB/s (hard disk, network share); check with
   `scripts/real/ar_c4_cost_gate.sh FILE` there first. Cross-file dedup for model families sharing tensors.
4. `AR-08`/`AR-19` evidence sidecar + paired calibration for Auto.

### 6a. 2026-12-07 cloud pass and the checks left for the full PC pass

Built 2026-12-07: `AR-20` prefix flights (53 A/D; 8-request cold burst 6.3-6.7x faster), shared-prefix attention
tiles, `AR-07` SWA reclaim. Measured and not built: `AR-06`, `AR-12`, `AR-16`, tiles on sliding-window layers
(bound ~2% of prompt time). R9 shortest-first admission: opt-in, see the catalog row for its A/B.

Checks that need the owner's PC (one full pass, PC runs paused until then):

| Item | Why the cloud host cannot answer it | Script |
|---|---|---|
| `AR-13` credit-based prefetch | Needs a model larger than RAM | out-of-core model on A: |
| `AR-14` scan-resistant pinned cache | Needs a model larger than RAM (repeated sweeps) | out-of-core sweep on A:, compare read amplification with plain mmap |
| `AR-C4` NXWP tile leases | Cloud disk ~2 GB/s, far above the ~155 MB/s break-even | `scripts/real/ar_c4_cost_gate.sh FILE` on A: |
| Thermal-aware admission (NX-14) | No CPU/GPU temperature in the cloud | sustained burst with fourth-mode thermal readings |
| Compressed KV, F16C, tiles, SWA reclaim, prefix flights on the PC CPU | Different CPU (5900X) | `tests/real/runtime/test_kv_store_real.py`, `scripts/real/shared_tiles_ab.sh`, `scripts/real/ar07_swa_reclaim_real.py`, `scripts/real/prefix_flight_probe.py` |

**PC pass result (2026-12-07, Ryzen 9 5900X, run [`2026-12-07_202800Z_arena-pc-pass_59b3b11`](../../HistoryTest/runs/2026-12-07_202800Z_arena-pc-pass_59b3b11/RUN.md)):**
prefix flights cold burst 30.8/32.8 s -> 5.0/4.6 s (= warm); shortest-first admission short requests 29.2 -> 15.2 s,
long +3%; compressed KV 0.98x overall, same tokens, but 0.58-0.65x on SmolLM2 long prompts (open watch item); tiles
~5% on Qwen prefill, no change on SmolLM2 or the short shared batch; AR-C4 gate fails on the A: NVMe (3.9 GB/s vs
185-251 MB/s break-even), so it stays unbuilt. Out-of-core candidate for AR-13/AR-14: DeepSeek-V3-0324 Q4_K_M, 376.7 GB
(~3.9x RAM) on A:.
