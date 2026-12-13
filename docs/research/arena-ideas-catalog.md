# Arena ideas catalogue: every idea in arena-nexus-engine, sorted by how concrete it is (with lab tests)

**Date:** 2026-12-06. **Source:** `Shatoshinakamoto/arena-nexus-engine` main at `8b2e3b1`, all 181 Markdown
files (about 250,000 words). That covers the `nexus-engine/` chapters 01-53 and their evidence notes, the
`compression/` README, the `references/biollm/` brainstorm and research corpus (agentic-flows, beyond-single-shot,
bio-capabilities, computer-llm, einsum-core, llm-next, nexus-engine brainstorm, ADRs, backlog, risk register and
open problems), `P2P-AI/` 01-08 and `nexus-develop/`.

**Companion page:** [arena-suggestions-audit](arena-suggestions-audit.md) has the engine-code audit (AR ids) and what
was built on 2026-12-06. This page lists **every** idea, including the brainstorm ones, and adds small cloud
experiments (L ids) for the ideas that were not yet concrete. **Credit:** all ideas are from the Arena (arena.ai)
research workspace (see [CREDITS.md](../../CREDITS.md)); experiments and verdicts below are ours.

## How to read the status

| Status | Meaning |
|---|---|
| **DONE** | Already in NEXUS (engine, P2P-AI or Develop) with a test. |
| **CONCRETE** | Clear design, a clear pass/fail gate and nothing left to discover: can be built now. |
| **POSSIBLE** | Plausible, but its value depends on a measurement nobody has made on real models yet. |
| **SPECULATIVE** | No credible mechanism or no way to measure it with what we have. Parked. |
| **REJECTED** | Arena's own evidence, our lab, or counting/physics says it cannot deliver what it promises. |
| **OUT OF SCOPE** | Belongs to another project, for example the wet-lab BioLLM program. |

Arrows such as `POSSIBLE -> CONCRETE` mark verdicts changed by this round's lab tests (section 2).

## 1. Summary

| Area | Ideas | Done | Concrete | Possible | Speculative | Rejected |
|---|---|---|---|---|---|---|
| A. Runtime execution and attention | 41 | 12 | 10 | 8 | 2 | 9 |
| B. Memory, KV and allocation | 12 | 3 | 5 | 2 | 0 | 2 |
| C. Scheduling, admission and overlap | 12 | 3 | 5 | 3 | 0 | 1 |
| D. Auto, evidence and standards | 12 | 4 | 5 | 2 | 0 | 1 |
| E. Agents, mid-prompt and project-scale work | 33 | 12 | 10 | 9 | 0 | 2 |
| F. Compression and storage | 30 | 9 | 3 | 3 | 0 | 15 |
| G. Mathematics and physics menu | 26 | 2 | 4 | 7 | 4 | 9 |
| H. P2P-AI network | 14 | 7 | 4 | 3 | 0 | 0 |
| I. Develop / Project Studio | 9 | 6 | 3 | 0 | 0 | 0 |
| **Total (A-I)** | **189** | **58** | **49** | **37** | **6** | **39** |
| J. BioLLM wet-lab corpus | 40+ | out of scope | | | | |

Each row is counted once, under the status of its first bold label. One row can bundle several closely related Arena ideas.

## 2. Lab results this round (small cloud runs, real weights, real text)

All of these ran on a 4-vCPU cloud machine through a plain numpy reference forward pass of **Qwen2.5-0.5B-Instruct**.
The pass was checked first: "The capital of France is" continues with " Paris". Each experiment used 1,024 tokens of
three texts:
- unseen technical prose (perplexity 29.8);
- Python source (`json/decoder.py`, perplexity 3.96);
- the GPL-2 licence (perplexity 1.60).

L11 used SmolLM2-135M base vs Instruct. Script: `scripts/real/arena_idea_lab.py`, `scripts/real/task_vector_lab.py`.

| Lab | Idea tested (Arena id) | Result (the three texts) | Verdict |
|---|---|---|---|
| L1 | Exact-key sufficient statistics (NX-17) | 0 duplicate key vectors out of 49,152 per text | **REJECTED**: nothing to merge after RoPE |
| L2 | Sparse V reads with known omitted mass (NX-19, EXP-M4) | Keys needed for 99% of attention mass: 32%, 28%, 28% of visible keys; for 99.9%: 54%, 49%, 50% | **POSSIBLE** only for long contexts with an approximate mode; at 1K tokens at most about 2-3x fewer V reads at 1% mass loss |
| L3 | Center-radius page bounds for exact skipping (R4, NX-12) | 0% of 16-token pages skippable with a guaranteed omitted mass below 1e-3 | **REJECTED**: Cauchy-Schwarz bound too loose on real keys |
| L4 | Sign-bit scores / random-projection sketches as a cheap prefilter (EXP-M3, R2) | Top-8 recall: sign bits 25-27%, 16-dim projection 10%; top quarter of keys by sign bits holds only 66-68% of the mass | **REJECTED** for float models (Arena already limited it to ternary) |
| L5a | FP16 KV cache (NX-08, RTM-8) | KL about 0, top-1 agreement 99.8-99.9%, perplexity unchanged | **CONCRETE**: halves KV memory, no measurable loss |
| L5b | int8 KV, per token and head | Top-1 agreement 89.7%, 94.7%, 89.4%; perplexity +4%, +3%, +16% | not good enough alone |
| L5c | int8 KV with **centered keys** (softmax gauge, NX-18) | KL 10x lower than L5b; top-1 95.9%, 97.9%, 95.4%; perplexity +0.2%, +0.6%, +2% | **POSSIBLE -> CONCRETE**: subtract a fixed per-head key mean before quantizing (exact in real arithmetic, because the shift adds one constant per query). Quarter of f32 KV memory |
| L5d | int4 KV (centered or not) | Top-1 69-84% even centered | **REJECTED** at this group size |
| L6 | Randomized Hadamard rotation before 4-bit weights (EXP-N2, llm-next M1, Q1) | Weight error -11%; mean KL -19%, -24%, -12%; perplexity 37.5->34.7, 4.76->4.43, 5.49->4.81 | **REJECTED after engine test (2026-12-06)**: built as `Q4_0H`, but the engine run 102504Z gave perplexity +1.6% (Qwen) / +1.9% (SmolLM2) vs GGML Q4_0. Weight error still -10%, but the lab baseline (absmax/7) was weaker than GGML Q4_0 (max/-8). Code reverted. |
| L7 | Tiled online softmax (NX-04, EXP-O1) | 1 of 4,032 outputs bit-identical to two-pass; largest relative difference 7.8e-7 | **CONCRETE as opt-in numerical mode only** (confirms Arena ch.47); never the strict default |
| L8 | Prompt-lookup drafts (NX-13) | Proposal made at 58-67% of positions, first token accepted 15-29%, about 0.2-0.56 tokens accepted per proposal of 8 | **CONCRETE (AR-10)**: keep drafts short and turn them off when acceptance is low |
| L9 | Cheap uncertainty as an escalation trigger (EXP-E4, EXP-S5, R1, R14) | Flags wrong next tokens with AUROC 0.86, 0.88, 0.89 (top-1 probability); entropy 0.83-0.87 | **DONE** (2026-12-06): `GenerationResult::confidence`; real-engine AUROC 0.84 / 0.82 ([answer-confidence](../features/answer-confidence.md)); task-level escalation still needs EXP-S5 |
| L10 | Fibonacci / power-of-two page classes (EXP-M6, R6) | Waste for a lognormal chat mix (median 546 tokens): fixed 16-token pages 0.7%, Fibonacci 11.8%, power-of-two 13.5%, fixed 256 11.3% | **REJECTED**: small fixed pages (what NEXUS has) win |
| L11a | Exact base + delta storage (R5, computer-llm P2, task vectors) | Fine-tune XOR base: 8.38 bits/weight vs 10.67 for the fine-tune alone (order-0); only 2.3% of words identical | **DONE** (2026-12-06, AR-C6): `nexus-weightpack pack --base`; real codec 178.6 -> 141.2 MB (-21%) on SmolLM2-135M instruct vs base |
| L11b | Low-rank delta for a full fine-tune | Rank 128 keeps 63% of delta energy; end-to-end KL 0.05 (rank 128), 0.11 (rank 32) vs the real fine-tune | **REJECTED** for full fine-tunes; only LoRA-style adapters are low rank (already supported) |
| NX-31 | Second codec layer on packed weights | zstd-19 / xz-6 on top of `.nxwp`: 0.0% (BF16), 0.4% (Q4_0) | **REJECTED** |

Evidence:
- [2026-12-06_064725Z_arena-idea-lab_bc4458e](../../HistoryTest/runs/2026-12-06_064725Z_arena-idea-lab_bc4458e/RUN.md) (L1-L10);
- [2026-12-06_065233Z_arena-idea-lab_bc4458e](../../HistoryTest/runs/2026-12-06_065233Z_arena-idea-lab_bc4458e/RUN.md) (L11);
- [2026-12-06_065327Z_arena-idea-lab_bc4458e](../../HistoryTest/runs/2026-12-06_065327Z_arena-idea-lab_bc4458e/RUN.md) (NX-31).

**Limits.** These are small runs:
- One 0.5B model, three texts of 1,024 tokens each, teacher forced.
- The quantizers are simple symmetric absmax.
- The KL and perplexity numbers compare arms fairly, but they are not task-quality scores.

Each CONCRETE item still needs its engine gate: the same test inside `nexus-runtime`, plus a task check before it
becomes a default.

## 3. Catalogue

### A. Runtime execution and attention (ch.01, 03, 10, 13, 19, 26, 42, 45; einsum-core; brainstorm 08-12)

| Idea | Source | Status | Note |
|---|---|---|---|
| One model load per identity (singleflight) | NX-01, NX-20, ch.12/13/43 | **DONE** | AR-01 (2026-12-06) |
| Late prefix lookup for an untouched session | ch.53 B | **DONE** | AR-02 |
| Fused multi-input low-bit kernel / unpack once for several inputs | NX-05, NX-27, ch.19 C | **DONE** | RTM-5/7 batched kernels |
| Combine compatible prefill and decode sweeps | NX-25, ch.19 A | **DONE** | sweep modes, serving batches |
| Shared-prefix pages (compute once, COW) | NX-15 (storage half), EXP-O5/O9, EXP-N5 | **DONE** | prefix cache with page sharing |
| Persistent CPU pool, batched weight reuse | ch.37 | **DONE** | matvec pool |
| Prompt-lookup / early-exit drafts | NX-13, R13 | **DONE** (drafts), **CONCRETE** auto-off (AR-10, L8) | |
| Local continuous batching | EXP-E3, einsum-core 02 | **DONE** | `serving.rs` |
| Vectorized exp in softmax | EXP-O2, F2 | **DONE** | fast kernels |
| Request-path hygiene, split god-crate | F5/F6, EXP-O6 | **DONE** (partly) | workspace crates split over time |
| Mixed native/direct loaders | ch.37 | **DONE** | |
| Speculative verify of several draft tokens in one sweep | ch.42 §6 | **DONE** | RCR-8 |
| Scratch reuse in attention, zero steady-state allocations | NX-02, E1, EXP-O4, F4 | **CONCRETE** | AR-03 |
| KV-group/head sharding across the pool | NX-03 | **DONE** (LAT-1, LAT-11, compressed split) | AR-04 |
| Online softmax as an opt-in mode | NX-04, E3, EXP-O1, F1 | **CONCRETE (opt-in only)** | L7: not bit-identical |
| Allocation-light matvec dispatch | ch.37 P1 | **CONCRETE**, measured: allocations are ~50 ns of a ~1.2 us dispatch (0.1% of a decode step); not built | AR-12 |
| Prefix instrumentation (cold same-key overlap, time-to-ready) | ch.53 A | **DONE** (2026-12-07) | AR-20 counters in `/api/ps` |
| Frontend prefix preparation | ch.53 C | **DONE as prefix flights** (ch.53 D, 2026-12-07) | AR-20: 8-request cold burst 6.3-6.7x faster, no client change needed |
| Scan-resistant pinned cache for out-of-core sweeps | ch.42 C | **CONCRETE**, needs the PC pass | AR-14: only matters when weights exceed RAM (repeated sweeps re-read evicted pages); the cloud host cannot hold a realistic out-of-core model. Measure read amplification against plain mmap on the owner's PC (A:) in the full PC pass before any build. |
| Einsum planner (runtime picks order from named dims) | EXP-M6, einsum-core 06 | **CONCRETE** (small) | as an internal dispatcher only, never a user flag |
| Shared-prefix attention tiles (several queries per page read) | NX-15 (compute half), ch.10 | **DONE** (on by default, bit-identical) | Engine A/B 2026-12-07: prompt processing 2-6% faster, 8-request shared-prompt batch ~7% faster (run `070005Z`); kernel lab 1.4-1.5x at 1.4K, 2.1-2.2x at 4K (run `065105Z`). The +10% served gate is met only for long shared prompts; kept because it is exact and never slower in the runs. Sliding-window layers still fall back (2026-12-07, not extended): a windowed layer reads at most its window (512 on Gemma) instead of the whole prompt, so at 1.4K the attention the tiles could save is about 512/1,400 of the full-attention case, a bound of roughly 2% of prompt time from the 2-6% measured above: below the +10% gate. |
| Attention-state paging (monoid merge of partial softmax states) | EXP-M1 | **CONCRETE (opt-in)** | same numerics caveat as L7 |
| In-flight prefix dependency (followers wait for a producer) | ch.53 D, NX-16 | **POSSIBLE** | only with evidence after ch.53 C |
| Sparse V reads with known omitted mass | NX-19, EXP-M4 | **POSSIBLE** | L2: modest at 1K tokens; needs long-context test |
| Quadrature / landmark attention | EXP-M2, einsum-core 04 | **POSSIBLE** (approximate) | quality bar first |
| Hybrid long-context swap (approximate layers) | EXP-E2 | **POSSIBLE** (approximate) | |
| Entropy-targeted temperature ("Focus") | EXP-M5 | **POSSIBLE** | tested 2026-12-13 as ACC-5 (output-sampling form, `NEXUS_SAMPLER_ENTROPY_CAP`, off by default): -7.5 pts per sample and -11.25 best-of-4 on 80 LCB easy problems, so not recommended ([retest](accuracy-retest-dropped-items.md)) |
| Verifier-guided offline schedule search | ch.45 | **POSSIBLE** | research tool |
| Strassen-style matmul identities | ch.45 §5 | **POSSIBLE** (offline) | Arena: a verified identity is not bitwise equivalence |
| Cross-request dictionary coding of prompts / residual multiplexing | llm-next 03 P1 | **POSSIBLE** | |
| Multi-prompt speculative draft trees | llm-next 03 P2 | **SPECULATIVE** | |
| Speculative jury execution | computer-llm 01 P4 | **SPECULATIVE** | Arena: reject by default |
| POPCNT / sign-dot ternary scores | EXP-O3, EXP-N1, F3 | **REJECTED** for float models (L4); ternary track only | |
| Exact-key sufficient statistics | NX-17 | **REJECTED** (L1) | |
| Center-radius page bounds | R4, NX-12 | **REJECTED** (L3) | |
| Bitwise magnitude x direction scores for float models | EXP-M3 | **REJECTED** (L4) | |
| Query-independent attention summaries | ch.02 C1 | **REJECTED** | summaries depend on the query |
| Skipping softmax mass called "exact" | ch.02 C3 | **REJECTED** | it is approximate |
| Wholesale softmax removal | einsum-core 01 | **REJECTED** | recall cost |
| Semantic KV reuse across different prompts | llm-next 03 P3 | **REJECTED** | quality risk |
| Fork-and-diverge execution trees on structured traffic | computer-llm 01 P3 | **REJECTED** | negative on structured traffic |

### B. Memory, KV and allocation (ch.04, 18, 49, 50; NX-06/07/08/18)

| Idea | Source | Status | Note |
|---|---|---|---|
| Paged KV with copy-on-write | ch.49 | **DONE** | |
| Sliding-window masks | NX-07 | **DONE** (masks) | |
| Bounded checkpoint / linger store | ch.48, R12 | **DONE** | MPX-10 |
| FP16 KV | NX-08 | **DONE** (opt-in, L5a) | RTM-8, `NEXUS_KV_DTYPE=f16` |
| int8 KV with centered keys | NX-18 | **DONE** (opt-in, L5c) | AR-21, `NEXUS_KV_DTYPE=int8c`; AR-21b in-place kernel done |
| Unique byte ledger across owners | NX-06, A5 | **CONCRETE**, measured: gain only when the KV budget binds; not built | AR-06 |
| SWA page reclamation (with undo support) | NX-07, EXP-O8 | **DONE** (opt-in; -41% KV on Gemma 4 E2B at 1.4K tokens, bit-identical) | AR-07 |
| COW-aware admission (predict copy-on-write) | ch.49 | **CONCRETE**, measured: no copies happen in today's flows; not built | AR-16. The prefix cache shares whole pages only, so a continuing session's first append opens a new page and never copies a shared one. Run `2026-12-06_210321Z_ar06-ledger_de4fe59`: 8 sessions kept all 86 shared pages after 32 decode tokens each. Only forks of a mid-page state (rare) copy one page. |
| Encoded-RAM cache-fit crossing | NX-24, NX-28 | **POSSIBLE** | cost gate in [weightpack](../features/weightpack.md): only for disks slower than about 130 MB/s |
| Allocator posture (`MALLOC_ARENA_MAX`, huge pages) | EXP-O10 | **POSSIBLE** | needs a decode benchmark on the PC |
| Fibonacci page sizes | EXP-M6, R6 | **REJECTED** (L10) | |
| int4 KV at 64-element groups | | **REJECTED** (L5d) | |

### C. Scheduling, admission and overlap (ch.03 §5, 26, 50, 51; NX-14, NX-26; R9)

| Idea | Source | Status | Note |
|---|---|---|---|
| KV-budgeted batching scheduler | | **DONE** | |
| Thermal safeguards (fourth mode), GPU safety rules | NX-14 | **DONE** (partly) | |
| Tokenwise default for big models (prefetch opt-in) | ch.37 | **DONE** | |
| Global prefill budget per tick + fairness debt | ch.51, AR-18 | **DONE** (opt-in) | `NEXUS_BATCH_PREFILL_BUDGET`: streamed answer 71 s -> 41 s during a 4-prompt burst (2026-12-06) |
| Thermal-aware admission queue | NX-14 | **CONCRETE**, needs the PC pass | The cloud host exposes no CPU/GPU temperature; fourth-mode thermal safeguards and DRV-8 drive temperature already pause work. Measure sustained p95 under heat on the owner's PC before building an admission hook. |
| Backpressure + service discipline | R9 | **DONE** (2026-12-07) | Bounded queue (`NEXUS_BATCH_MAX_QUEUED`, refuses when full) already existed; added shortest-prompt-first admission with an 8-skip starvation bound, default on (`NEXUS_BATCH_ADMIT=fifo` restores FIFO). Short requests behind long prompts: mean 73-78 s -> 11 s, long ones and total time unchanged (run `080500Z`). |
| Credit-based lookahead prefetch | ch.37 P1 | **CONCRETE**, needs the PC pass | AR-13: only matters for out-of-core models (weights bigger than RAM), which the cloud host cannot run at a realistic size; measure on the owner's PC (A:) in the full PC pass before any build. |
| Completion fences, all-pool reservation | ch.50 | **CONCRETE** when GPU overlap lands | AR-17 |
| Phase-dense cohorts vs whole/pipeline | NX-26, ch.26 | **POSSIBLE** | toy trace only |
| Decode once, serve a cohort (sliced big models) | ch.24 §2 | **POSSIBLE** | |
| Data-movement economics / weight-stationary tiles | R8 | **POSSIBLE** | profiling first |
| Claimed "8x" from toy cohort traces | ch.26 | **REJECTED** | Arena itself |

### D. Auto, evidence and standards (ch.06, 20, 47, 52; NX-09/22/29; UMM/UPS; EXP-N6)

| Idea | Source | Status | Note |
|---|---|---|---|
| Analytical hardware profile + auto-tune | NX-09 | **DONE** | `hardware.rs`, `auto_tune.rs` |
| Predict-then-confirm fit (`nexus-fit`) | ch.52, RTM-D1 | **DONE** | |
| Universal Model Manifest inside `.nxm` | UMM, brainstorm 04 | **DONE** (UNX manifests) | |
| Detection -> capability vectors | brainstorm 04 | **DONE** | `nexus-detect` |
| Evidence sidecar (portable record, NX-Probe 0.1) | ch.06, ch.47 | **CONCRETE** | AR-08 |
| Paired calibration with frozen confirmation | ch.52 | **CONCRETE** | AR-19 |
| One benchmark schema with simulated/imported labels | ch.37 P0 | **DONE** (2026-12-07) | AR-11: `provenance` in every benchmark archive entry |
| `nexus-probe` probe suite subcommand | UPS, EXP-N6 | **CONCRETE** | k=16 probe budget from twin evidence |
| Uncertainty-aware Auto (pessimistic bound, abstain) | R1, NX-22 | **CONCRETE** | L9 shows cheap signals are informative |
| Auto memory/codec/admission policy | NX-29 | **POSSIBLE** | after AR-06 |
| a,b,c analytic solver | computer-llm 04 | **POSSIBLE** | overlaps `nexus-fit` |
| One universal intelligence score | ch.06, 20 | **REJECTED** | Arena itself |

### E. Agents, mid-prompt and project-scale work (ch.05, 12, 20, 46, 48; agentic-flows F1-F15; beyond-single-shot)

| Idea | Source | Status | Note |
|---|---|---|---|
| Versioned, acknowledged mid-prompt injection | NX-10, NX-21, ch.12/13 | **DONE** | MPI/MPX |
| Rewind / branch / compaction | ch.46, R12 | **DONE** | |
| Sweep modes (incremental, until answered) | NX-11 | **DONE** | |
| Typed injection records and in-context ACLs | agentic 01, F6 | **DONE** (partly) | MPX authors; Develop person-only fields |
| ToolCards (compact tool schemas, full schema on demand) | brainstorm 01 T1 | **DONE** | |
| Airlock (context middleware) | brainstorm 01 | **DONE** | |
| Delegation receipts | F10 | **DONE** (partly) | tool receipts in Develop |
| Delta-personas on one base | F12 | **DONE** | personas |
| Parallel tool swarms on one shared prefix | F5 | **DONE** (partly) | prefix sharing + batching |
| Quorum / committee sizing | F13, EXP-N7, EXP-A5 | **DONE** (fixed quorums) | adaptive sizing open |
| Resumable projects, living repos | P1, P2 | **DONE** (partly) | Develop board |
| Oversight by exception, privacy by architecture, offline first | P5, P7, P8 | **DONE** (partly) | |
| Small-model task capsules with hidden tests | NX-11, EXP-S1 | **DONE** (partly) | DEV-10 `work`: one item per fresh context with only its files = the capsule. Tests stay visible read-only on purpose: CWF-10 runs showed the 1.5B worker needs the check's text to pass, so hiding them was not built |
| Fix-after-prompt loop: tests in the graph, failure localization, delta repair | T1-T3, EXP-S2 | **DONE** (partly) | DEV-10 2026-12-07: check failures fed back per round (CWF-10), long files shown as outline + relevant blocks and changed by `EDIT:` search/replace (6f4404d8); real Qwen2.5-Coder 1.5B wrote no EDIT block (whole-file answers now refused for long files), so no gain shown yet; 7B+ check on the PC ([run](../../HistoryTest/runs/2026-12-07_114619Z_dev10-delta-repair_c0f3a95/RUN.md)) |
| Revision-guarded replay of tool receipts | ch.46 | **DONE** | AR-15 in `work` (43bc1e06): unchanged tree hash replays the check result and tells workers nothing changed |
| Incremental build semantics for agents (content-addressed facts) | R10, ch.30 | **CONCRETE** | |
| Quantified when-to-ask (escalation) | F7, EXP-A4, EXP-S5 | **DONE** (signal, L9) | `confidence` in results |
| Budgeted branch-aware checkpoint retention | ch.48 | **CONCRETE** | not built 2026-12-07: `work` keeps no checkpoints yet (MPX-10 linger store already has its own budget); revisit with a checkpoint store |
| Protected intent section | F6 | **DONE** (partly) | Develop project instructions and coordinator rules are person-only; `work` puts the goal in the fixed prompt head, workers cannot change it |
| Pairwise drift alarm for co-editing | F8 | **CONCRETE** | not needed in `work` 2026-12-07: the planner gives each file to one item only, so workers never co-edit a file |
| Storage-aware agent repair fleet | NX-30, P4 | **CONCRETE** | after AR-06 |
| Adaptive committee sizing | EXP-A5 | **CONCRETE** | built opt-in 2026-12-13 as ACC-1 (`nexus-develop work --candidates N`, adaptive best-of-N on the approved check): Qwen2.5-Coder-1.5B 13.75% → 42.5% on 80 LCB easy problems ([retest](accuracy-retest-dropped-items.md)) |
| Playbook cards (procedural memory) | F1, EXP-A1, T4 | **POSSIBLE** | collapse guard needed |
| Flat-context long-horizon loops, artifact-as-disk | F2/F3, EXP-A2 | **POSSIBLE** | |
| Autonomy ladder L0-L3 gated by verifiers | F4, EXP-A3 | **POSSIBLE** | |
| Human-curated playbooks | F9 | **POSSIBLE** | |
| AgentCards | F11 | **POSSIBLE** | gated by EXP-N6 |
| Mentor context surgery by a stronger model | F14, EXP-A6 | **POSSIBLE** | |
| Cross-lineage safety for agent pools | F15 | **POSSIBLE** | |
| Overnight bounded self-improvement | P3 | **POSSIBLE** | |
| Cost-normalized parity of small vs big models | P6, EXP-S3 | **POSSIBLE** | needs a task suite |
| Monolithic context rewrites | agentic 02 | **REJECTED** | context collapse |
| Self-assessment as closure evidence | beyond-single-shot 02 | **REJECTED** | |

### F. Compression and storage (ch.14-41; NX-23/24/28/31-34; compression/ README)

| Idea | Source | Status | Note |
|---|---|---|---|
| Field split + entropy coding of weights (NXMW/NXME) | ch.36-38 | **DONE** | NXWP |
| Mantissa conditioned on exponent (NXMC's only real win) | ch.39 | **DONE** | `bf16c` |
| Verified tiles, per-tile hash, ranged reads | ch.43 | **DONE** | |
| Dedup of repeated blocks / duplicate tensors | ch.35 | **DONE** | `ref` + repetition probe |
| Real checkpoint compression census | NX-23 | **DONE** | weightpack §8 |
| Format-aware heterogeneous layers per file region | ch.33 | **DONE** | per-tile codec choice |
| Model-aware storage of K-quants and legacy quants | ch.36 | **DONE** | |
| MD5 before/after validation (we use SHA-256) | ch.39 | **DONE** | |
| Adapter transport compression | ch.37 | **DONE** | |
| Delta-against-base codec for fine-tunes | R5, L11a | **DONE** (AR-C6) | `--base`, -21% measured with the real codec |
| Runtime tile leases from NXWP (weight provider) | ch.37 P1, ch.43 | **CONCRETE** for slow disks only; gate fails on the cloud host (2 GB/s disk vs ~155 MB/s break-even) | AR-C4, cost gate |
| Restartable bounded codec chains with sliced access | NX-32, NX-33 | **CONCRETE** (adversarial tests exist for NXWP) | |
| Encoded-RAM cache tier | NX-24, NX-28 | **POSSIBLE** | |
| Per-class chain selection for served frontier | NX-34 | **POSSIBLE** | |
| Cross-file dedup across a model family | ch.35 | **POSSIBLE** | |
| Rank-1/2/3 exact predictors, multi-anchor, adaptive (NXMC/NXMA/NXAD) | ch.39-41 | **REJECTED** | never selected on real weights |
| Second codec layers | NX-31 | **REJECTED** | lab NX-31 |
| Russian-doll nesting to any requested size | ch.21, 31 | **REJECTED** | counting limit |
| Requested target sizes beyond feasibility | ch.22, 34 | **REJECTED** (honest refusal kept) | |
| Physical 16/32/64-character recovery tokens | ch.14, 17 | **REJECTED** | only for procedural data |
| Hash -> original recovery | ch.14 | **REJECTED** | impossible |
| VRF / blockchain / ledger recovery as compression | ch.25, 27-29 | **REJECTED** | references, not compression |
| Incremental recompression with a pass count | ch.32 | **REJECTED** | count becomes the data |
| Auxiliary-variable recovery envelopes | ch.23 | **REJECTED** for single files; collections only | |
| SQLite BLOB weights | ch.44 | **REJECTED** | control plane only |
| Seed + generator for real weights | ch.14 C | **REJECTED** | |
| Lossless "10,000:1 terabyte" | ch.14 | **REJECTED** | |
| Thermodynamic entropy loophole | ch.16 | **REJECTED** | |
| Low-rank deltas for full fine-tunes | L11b | **REJECTED** | |
| NXLC seekable block codec for general data | ch.15 | **REJECTED** for models (NXWP covers it) | |

### G. Mathematics and physics menu (ch.07 R1-R14; computer-llm 03; llm-next 01-04; ch.11; P2P-AI 04)

| Idea | Source | Status | Note |
|---|---|---|---|
| Gaussian uncertainty for routing / Auto | R1, brainstorm 03 R2 | **CONCRETE** | see D |
| Hadamard rotations against outliers | computer-llm 03 §4, M1, Q1, EXP-N2 | **REJECTED** (L6 engine test) | lab gain did not hold against GGML Q4_0 |
| Queueing math (Erlang C, square-root staffing, power of two choices) | R9, P2P-AI 08 | **CONCRETE** | P2P thread |
| Softmax gauge symmetry (subtract common components) | ch.11 §1 | **CONCRETE** (L5c) | |
| Compression as a capability metric (bits per token) | llm-next 01 §1 | **DONE** | perplexity / KL in evals |
| Annealing-inspired schedules, Born-rule sampling | M3, M4 | **DONE** (samplers) | |
| Random-projection retrieval sketches | R2 | **REJECTED** for attention (L4); fine for document retrieval | |
| Gaussian quantization-error model | R3 | **POSSIBLE** | offline sensitivity ranking |
| Sensitivity-ranked load-time requantization | computer-llm 02 P1 | **POSSIBLE** | pairs with L6 |
| Chebyshev fits / adaptive search for Auto | R7, computer-llm 03 §6 | **POSSIBLE** (offline) | |
| Partial evaluation / prompt compiler | R11 | **POSSIBLE** | |
| Exact low-rank V when it exists | ch.11 §4 | **POSSIBLE** | rare in practice |
| Gaussian random features (approximate linear attention) | ch.11 §5 | **POSSIBLE** (approximate) | |
| Score all keys, read values selectively | ch.11 §6 | **POSSIBLE** | same as NX-19 |
| Entropy-adaptive compute depth (surprise-gated) | llm-next 01 §2, B1 | **SPECULATIVE** | needs trained exits |
| Error-correcting codes as architectural redundancy | llm-next 01 §4 | **SPECULATIVE** | |
| Tensor-network weight compression | M1 | **SPECULATIVE** (lossy) | |
| Quantum-train offline weight generation | M2 | **SPECULATIVE** | |
| Fibonacci hashing, phi-prefetch | brainstorm 02 §4 | **REJECTED** | plain hashing is fine; L10 |
| Fibonacci page sizes | EXP-M6 | **REJECTED** | L10 |
| Fourier schedules | computer-llm 03 §5 | **REJECTED** (no use found) | |
| Amplitude encoding as packed weights | M5 | **REJECTED** | framing only |
| Interference as attention | M7 | **REJECTED** | |
| Landauer-limit throughput claims | R8 | **REJECTED** | |
| Physics or biology as free compute | ch.02 C8 | **REJECTED** | |
| Arithmetic-coded airlock transport | EXP-N4, EXP-021 | **REJECTED** for query-heavy traffic (Arena verdict) | |

### H. P2P-AI network (P2P-AI/01-08; owned by the P2P restructure thread, NR ids)

| Idea | Status | Note |
|---|---|---|
| Typed service graph instead of engine labels | **DONE** | NR-1/NR-2 |
| Routing modes, bounded until-solved ladder | **DONE** | NR-3/NR-5 |
| Automatic volunteer clusters without double counting | **DONE** | NR-4 |
| Tool-only and model-only stations | **DONE** | NR-6/NR-10 |
| One logical project store (CRDT, Merkle) | **DONE** (package) / wiring open | NR-11 |
| Private/public split, delegated admin | **DONE** (design) | private repo |
| Licence-aware routing | **DONE** | LIC thread |
| Fit cards and routing on measured fit | **CONCRETE** | NR-15 / RTM-19 |
| Host bandwidth budget for mixed engines | **CONCRETE** | |
| Queue-sized clusters (square-root staffing) | **CONCRETE** | |
| Shared host accounting across Ollama + NEXUS | **CONCRETE** | |
| Sliced inference over LAN/WAN | **POSSIBLE** | communication usually dominates |
| Vision budgeting (crop/tile/downsample modes) | **POSSIBLE** | |
| Evidence Auto per phase | **POSSIBLE** | same as D |

### I. Develop / Project Studio (nexus-develop/, P2P-AI 05-07; owned by the Develop thread, DEV ids)

| Idea | Status |
|---|---|
| Planning workspace, project graph, board | **DONE** (DEV-1..9) |
| Reviewed tool proposals, person-only approvals | **DONE** |
| Chat-first validation plans, acceptance predicate | **DONE** (partly) |
| Visible, reversible context shrink | **DONE** (context ring, Compact) |
| Attribution as an evidence workflow | **DONE** (credits flow) |
| Text-first requests without a fake AI | **DONE** |
| Model-backed planning adapter (real model run) | **CONCRETE** (DEV-2) |
| IDE/ADE as a client, not a second backend | **CONCRETE** |
| Local Actions compatibility (not security by YAML) | **CONCRETE** |

### J. BioLLM wet-lab corpus (references/biollm: bio-capabilities, ADR-001..011, open problems, twin, ethics)

**OUT OF SCOPE for NEXUS.** These cover organoid computing, the digital twin, STDP and connectomes. Examples:
EXP-015..020, S1-S9 (wetware coprocessor, bio-RLHF, organoid datacenters), the ideas backlog and open problems
P1-P8. They are a separate research program with its own ethics policy.

The only parts NEXUS uses are the method lessons it already follows:
- dead-culture controls, meaning a control arm for every claim;
- preregistered falsifiers;
- the k = 16 probe budget.

## 4. What changed because of the lab, in order of value

1. **FP16 KV (L5a):** halve KV memory with no measurable loss. This is RTM-8.
2. **int8 KV with centered keys (L5c, new AR-21):** a quarter of today's KV memory at about +0.2-2% perplexity. Centering
   is what makes int8 work. Gate:
   - the same test inside `nexus-runtime`;
   - a per-model calibration mean stored in the manifest;
   - a task check.
3. ~~Hadamard rotation before 4-bit requantization (L6)~~: rejected 2026-12-06 after the engine benchmark (perplexity rose 1.6-1.9% vs GGML Q4_0).
4. **Delta-against-base codec in NXWP (L11a):** done 2026-12-06 as `nexus-weightpack pack --base` (AR-C6), -21% measured.
5. **Token-level escalation signal (L9):** top-1 probability flags errors at AUROC about 0.87, which is ready to feed
   Auto and when-to-ask.
6. **Closed for good:** L1, L3, L4, L10, L11b and NX-31. Do not reopen them without new evidence.

## 5. Reproduce

```bash
python3 scripts/real/fetch_models.py            # Qwen2.5-0.5B-Instruct, SmolLM2-135M-Instruct
# SmolLM2-135M base: https://huggingface.co/HuggingFaceTB/SmolLM2-135M (model.safetensors, config.json)
python3 -m venv ~/venv-bench && ~/venv-bench/bin/pip install numpy tokenizers==0.22.1
~/venv-bench/bin/python scripts/real/arena_idea_lab.py --model <qwen dir> --text a.txt b.py c.txt --tokens 1024
~/venv-bench/bin/python scripts/real/task_vector_lab.py --base <smollm base> --tuned <smollm instruct> --text a.txt b.py
```
