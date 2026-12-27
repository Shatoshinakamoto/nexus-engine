# `.dbrt` as its own architecture and runtime: design, brainstorm and plan (`DBA-*`)

2026-12-08. Owner ask: treat `.dbrt` as a new model architecture and runtime in which a model's whole dataset is
categorized, a prompt only touches the categories it needs, data far bigger than RAM stays usable, the owner's
Ledger-SQLite idea (databases that prune and split into archives) is built on, every NEXUS format and runtime
optimization is reused, and the path leads to public database-model endpoints and database-server model runtimes.

Companion pages: [store benchmark plan and results](../research/dbrt-store-benchmark.md) (ten engines, measured),
[project overview](../reports/20261208-project-overview-remaining.md), what exists today:
[`.dbrt` container](../features/dbrt-container.md), [category database](../features/catdb-context.md), and the
owner's prototypes in `arena-nexus-engine` (`catdb/`, `dbrt/`, plan `docs/plans/dbrt-nexus-integration.md`).

**How to read the claims.** Every claim carries one of three labels:

* **Proven**: measured, here or in the arena prototypes, with a run you can repeat.
* **Prototype**: code exists and works on small data, not yet measured at scale or on the PC.
* **Speculative**: a design idea. It may not work. It needs a benchmark before anything is built (owner rule
  2026-12-06: build only what a benchmark shows is a real improvement).

## 1. What `.dbrt` is today

| Part | What it does | Status |
|---|---|---|
| `dbrt-nexus-v1` container | A whole NEXUS model in one `.dbrt` file: aligned tensor extents, SHA-256 per tensor, bit-identical logits to `.nexus` for every family the engine runs | Proven (12 family tests, nexus-engine) |
| Desktop convert and repack | `.nexus` ↔ `.nxm` ↔ `.dbrt` from Model Workshop | Prototype (cloud tests; desktop window check DBC-PC-1..4 pending) |
| `nexus-catdb` category database | Category > sub-category tree, naive-Bayes routing, routed FTS5 context into chats, exact teach/forget, research cache | Prototype (cloud tests) |
| `dbrt-cnb-tree-v1` classifier kind | Editable routing model trained from labelled text, 82.0% leaf accuracy on 20 Newsgroups | Proven in Python (arena rounds 3-7); no Rust executor yet |
| `dbrt-moe-v1` expert extents | MoE experts stored one extent per expert; a cold token reads only its top-k experts (8.8 ms vs 102 ms dense on a 32-expert layer; page faults ≈ k/E) | Proven in Python on a real Mixtral-layout checkpoint (arena round 9); not in the Rust runtime |

## 2. The core idea, and its honest limit

The owner's goal: "the whole dataset of a model categorized, so a prompt does not need all of it in memory."

What can be categorized, and what cannot:

| Kind of knowledge | Can it be split by category and paged in on demand? | Evidence |
|---|---|---|
| **External memory** (passages, facts, research pages, kNN-LM / RETRO style datastores) | **Yes.** Each category is a partition; a prompt reads only its partitions | Proven: this benchmark (routed SQLite search 12× faster with one file per category; each routed query opens about 1/20 of the store) and arena (84× fewer bytes per query at 4,096 leaves, ~2× faster cold) |
| **MoE experts** (DeepSeek, Qwen-MoE, Mixtral, GPT-OSS) | **Yes, per token**, because the model's own router already picks top-k experts | Proven in Python (arena round 9); Rust executor is DBA-7 |
| **Adapters** (LoRA per category or task) | Likely: one small adapter per category, loaded when routed | Speculative for quality; loading is cheap (Prototype in NEXUS adapter routing) |
| **Dense transformer weights** (attention, dense FFN) | **No.** Knowledge in a dense layer is spread over all weights; converting a dense FFN into experts is an open research problem (`docs/specs/nexus-format.md` §8 item 3) | Known limit |

So the realistic `.dbrt` model is **a small dense core plus categorized memory, categorized experts and categorized
adapters, all stored in one database-shaped file set**. The dense core (attention, embeddings, a few dense layers) is
loaded as usual from `.nexus`/`.nxm` extents. Everything that is large and topical lives in partitions that the router
pages in. This is the direction published work points to (kNN-LM, Khandelwal et al. 2020; RETRO, Borgeaud et al.
2022; product-key and memory layers, Lample et al. 2019 and Berges et al. 2024; MoE offloading, Eliseev and Mazur
2023; "LLM in a flash", Alizadeh et al. 2023). It is how "massive datasets without loading all of it" becomes possible
on today's hardware. A whole LLM living only in database rows, executed by SQL, was measured in the arena and is 19×
slower than mmap'd tensors (round 0). The database holds the catalog, partitions and edits; the hot math still runs on
aligned tensors.

## 3. Architecture

```mermaid
flowchart TB
  P[Prompt] --> R[Router tree: category > sub-category, confidence gate]
  R -->|confident| PM[Partition map: which partitions, which tier]
  R -->|not confident| ALL[Search all partitions]
  PM --> HOT[Hot tier: RAM, recent and frequent partitions]
  PM --> WARM[Warm tier: mmap'd extents on local SSD]
  PM --> COLD[Archive tier: sealed, hashed partition files, attached on demand]
  COLD -.->|later| REMOTE[Remote partitions: peers / public endpoint, verified per extent]
  HOT --> X[Executors]
  WARM --> X
  ALL --> X
  X --> CORE[Dense core from .nexus/.nxm]
  X --> MEM[Memory lookup: BM25 + vectors over routed partitions]
  X --> EXP[Expert extents: top-k MoE experts]
  X --> ADP[Category adapters]
  MEM --> CTX[Context into the prompt]
  CORE --> OUT[Answer]
  CTX --> CORE
  EXP --> CORE
  ADP --> CORE
  OUT --> ED[Edit journal: teach / forget / research cache]
  ED --> HOT
```

### 3.1 Router (Proven at small scale)

The catdb naive-Bayes router picks the right leaf for 87% of known-item and 75% of topical queries (top-2: 93% /
86%) on 20 Newsgroups. The arena's discriminative experts reach 82% leaf accuracy on full documents.

**Measured here:** routing a wrong prompt to one category loses what it needs. Known-item recall@1 falls from 0.95
(search everything) to 0.83 (routed). The fix measured in this benchmark is a **confidence gate**: route only when
the router's margin is above a threshold calibrated on separate data (95% precision), otherwise search everything.
See the benchmark page for the numbers. Gate + top-2 routing is the default this plan proposes (DBA-1).

### 3.2 Partitions and tiers: the Ledger-SQLite idea, generalised (Prototype → plan)

The owner's [Ledger-SQLite](https://github.com/Shatoshinakamoto/ledger-sqlite) keeps a ledger in three SQLite stores:
current, old and really old. `addBlock` appends to the current table. When a table passes its size cap, its oldest
rows move ("prune") to the next tier, and each tier can live in its own database file (`ThreeWayLedger`). Any table can
be exported to JSON for public read-only access. The design goal was bounded memory and disk, crash safety (ACID), and
cheap public reads.

Applied to `.dbrt`:

| Ledger-SQLite | `.dbrt` partition tiers |
|---|---|
| current / old / really-old tables | hot (RAM) / warm (mmap'd local file) / archive (sealed file) per category partition |
| prune by age when a table is over its cap | demote by **use**: a partition not routed to for N prompts moves down a tier; promote on use |
| separate database files per tier | **one file per category partition** (measured: `sqlite-fts5-partitioned` / per-partition extents), so a routed prompt opens only its files and an archive can be moved, copied or deleted alone |
| JSON export for public read | signed read-only snapshot of chosen partitions (the public endpoint in §6) |
| — (new) | **split** a partition when it grows past a size cap, by its sub-categories (the tree grows; arena round 5 found hand-made splits beat learned ones) |
| — (new) | **seal** an archive: SHA-256 per extent plus a manifest chained to the previous one (the HistoryTest / SQLite-NX HMAC seal-chain pattern), so a re-attached archive is verified before use |

Measured: the partitioned SQLite store cut routed text-search latency from 7.6 ms to 0.63 ms against the one-file
SQLite store, at the same quality. Opening a partition costs a few ms the first time, so the hot tier keeps its
handles open.

### 3.3 Storage engine (Proven by this benchmark; see the results page)

Ten engines were measured on the same real data, queries and routing. The results page has the full table and the
decision. In short, there is no single winner. The plan uses one engine for the catalog and edits, and one for the
hot read path:

* **Catalog, edit journal, research cache, provenance:** SQLite (already in nexus-catdb and SQLite-NX). It has the
  smallest query RAM, ACID edits, one-file portability, and FTS5 is good enough when partitioned.
* **Hot read path (postings, vectors, expert extents):** NEXUS-style aligned extents read through mmap, or LMDB, or
  Tantivy for text. These were 20× or more faster than the one-file SQL engines in this run (Tantivy 0.17-0.32 ms
  text, extents/LMDB 0.044 ms routed vectors). Which one goes in is decided by DBA-3's Rust re-measurement, because
  Python harness overhead dominates below 1 ms.
* **Not chosen for the embedded runtime:** PostgreSQL + pgvector (server, slowest text search here, and its HNSW
  filtered search lost recall under routing), DuckDB (analytics engine: 36 ms BM25), LanceDB (fast, but the largest
  RAM use at 0.5 GB). PostgreSQL stays a candidate for the **server** runtime in §6, where concurrency and
  administration matter more than single-query latency.

### 3.4 What NEXUS's own formats and runtime bring to `.dbrt`

| NEXUS piece | What it gives `.dbrt` | Status |
|---|---|---|
| `.nexus` aligned extents + manifest | The dense core and expert extents load zero-copy; same reader | Proven (DBRT-NX-1) |
| `.nxm` v2 segments + Merkle root | Verify only the segments a prompt touches; one file can carry core + partitions + catalog | Proven for models; partitions in `.nxm` are DBA-8 |
| Composite / universal `.nxm` | One file holding text, vision, audio models and their category stores | Prototype (UNX) |
| Q8_0 / Q4_0 / ternary kernels | Expert extents and memory vectors stored small and used in place | Proven kernels; use on `.dbrt` experts is DBA-7 |
| Sliced loads, `big_model.rs` slice plans, prefetch (native runtime) | The same slice planner decides which partitions to prefetch for the next prompt | Prototype |
| Spin worker pool, AVX2 attention (latency audit) | The routed scoring loops reuse the pool | Proven kernels |
| Neuro-Synaptic activation gate (`.nxn`) | Activation-sparsity profiles can mark which experts/partitions a category actually uses | Speculative for `.dbrt` |
| Sweep modes, three-level retrieval | Already a retrieval budget per prompt; the router feeds it | Prototype |
| SQLite-NX ledger (bitemporal claims, HMAC seal chain, hybrid FTS + cosine) | The natural catalog for teach/forget with provenance, and the seal chain for archives | Prototype (opt-in feature) |
| Peer swarm slice exchange, knowledge mesh | Partitions shared between the owner's machines or trusted peers, verified per extent | Prototype |
| `.nxu` signed updates, network training | Research-cache learning shipped as signed deltas, not raw text | Prototype format; trainer open |

## 4. Which capabilities matter most (ranked)

| Rank | Capability | Why it matters | Evidence | Plan id |
|---|---|---|---|---|
| 1 | Routed context memory with a confidence gate | Better topical context with less read per prompt, without losing exact recall | Proven here | DBA-1 |
| 2 | Per-category partition files with hot/warm/archive tiers | Data far larger than RAM. Only routed partitions are opened; archives can live on another drive | Proven: 12× routed speed-up for SQLite | DBA-2 |
| 3 | Exact teach / forget + research cache | Learns as it researches, never fetches a link twice, can forget exactly | Prototype (nexus-catdb) | done (DBC) |
| 4 | Fast hot path in Rust (extents/LMDB/Tantivy class) | 20× or more faster reads than one-file SQL engines | Proven here in Python; Rust re-measure | DBA-3 |
| 5 | Sealed, hashed archives with a manifest chain | Safe prune, move, and re-attach of archives (Ledger-SQLite + seal chain) | Design | DBA-4 |
| 6 | Partition split by sub-category on size cap | The tree grows with the data | Arena r5 negative result for learned splits; hand splits fine | DBA-5 |
| 7 | MoE experts executed from `.dbrt` extents | Per token, only k of E experts are read; very large MoE models on small RAM | Proven Python r9 | DBA-7 |
| 8 | Classifier-kind router in Rust + export catdb → `dbrt-cnb-tree-v1` | 82% vs 75% routing accuracy → gate fires more often | Proven Python | DBA-6 |
| 9 | Category adapters | Specialised behaviour per category | Speculative | DBA-9 |
| 10 | Self-training from the research cache (signed `.nxu` deltas) | "Learns as it researches" beyond retrieval | Speculative | DBA-10 |
| 11 | Public read-only database-model endpoint | Others query a published category store | Design | DBA-11 |
| 12 | Database-server model runtime | A server hosts the store and expert extents for many clients | Speculative | DBA-12 |

## 5. Brainstorm: what this could make possible (labelled)

* **Models whose knowledge is bigger than the machine.** Proven for the memory part: query RAM in this benchmark
  did not grow with the data for SQLite and sqlite-vec (0.9-1.1 MB of RAM after queries over a ~100 MB store at 8×),
  and routed search stayed 2-62× faster than searching everything at 8× the data, with the gap widening as data
  grows. A 1 TB categorized memory on SSD with a few GB of RAM is a direct extrapolation, not yet
  measured.
* **Topic-specialised behaviour without a bigger model.** Routed context raised topical precision@10 from 0.55 to
  0.75 here (Proven, retrieval only). Whether the answer quality of a chat model improves follows from RAG literature
  but is not measured in NEXUS yet (DBA-13 eval).
* **Instant, exact edits.** Teach a document in milliseconds and forget it bit-exactly (Proven, arena r7; Prototype in
  Rust). A dense LLM can't do this.
* **Research once, remember forever.** The research cache is keyed by the normalised URL (Prototype). Freshness rules
  (re-fetch after N days) are open.
* **Archives as tradeable units.** A sealed partition (for example "medicine/2025") can be shared, verified and
  attached by another NEXUS install (Speculative, builds on mesh/swarm).
* **Expert-level offload for MoE giants.** The 671B DeepSeek run on PC A: is bounded by RAM and disk reads. Expert
  extents in `.dbrt` reduce cold reads to the routed experts (Proven in Python on a small layer, not at 671B).

## 6. Path to public database-model endpoints and database-server runtimes

Stages, each opt-in and each with its own benchmark gate:

1. **Read-only snapshot endpoint** (DBA-11): publish chosen partitions as a sealed, signed snapshot. The Ledger-SQLite
   JSON-export idea, but with the SQLite or extents file itself. A server answers `POST /v1/nexus/catdb/op` `query`
   and `context` only. No teach/forget, no research.
2. **Remote partitions** (part of DBA-11): a client attaches a remote partition, fetches only the extents it routes
   to (HTTP range requests or swarm slices), and verifies each extent's SHA-256 before use.
3. **Database-server model runtime** (DBA-12): one server hosts the category store and the expert extents. Clients
   run the dense core locally. **Honest constraint:** one network round trip per token per MoE layer (10-50 ms
   each) makes per-token remote experts far too slow for interactive decode. Per-prompt retrieval (one round trip
   per prompt) is fine. Batched expert serving for many clients at once may be viable and must be measured.
   PostgreSQL is a reasonable server catalog here: it measured 1.8 ms vector search with HNSW. Its text search was
   slow (102 ms p50) and filtered HNSW lost recall, so the read path would still be extents.

Security for anything public (owner rules of 2026-12-07 apply): signed-in universal identity for writers, per-IP and
per-user caps, rate limiting, no teach from the public (poisoning, CWE-20), quarantine for imported partitions (the
nexus-mesh skills pattern), no personal data in shared partitions (CWE-359), licence of every source recorded
(licence routing), TLS 1.2+ only (Cloudflare Tunnel / Worker failover per the owner's server plan).

## 7. Tasks

All rows are opt-in, in separate files, committed to main as they land. A row moves to done only with a benchmark or
test archived in `HistoryTest/`.

| Id | Task | Status | Done when |
|---|---|---|---|
| DBA-0 | Design page, ten-engine store benchmark, project overview | done | This page, [benchmark](../research/dbrt-store-benchmark.md), HistoryTest runs linked there |
| DBA-1 | Confidence gate in nexus-catdb routing (calibrated margin; search all below it) and top-2 routing option | done 2026-12-09 | Verified [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) |
| DBA-2 | Per-category partition files in nexus-catdb with hot/warm/archive tiers, use-based demotion | done 2026-12-09 | Verified [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) |
| DBA-3 | Rust hot read path: aligned extents (postings + vectors) next to the SQLite catalog; re-measure against LMDB and Tantivy in Rust | done 2026-12-09 | [DBA-3 benchmark](../research/dba3-rust-hot-path-benchmark.md), [`2026-12-09_104446Z_dba3-rust-hot-path_bc70582`](../../HistoryTest/runs/2026-12-09_104446Z_dba3-rust-hot-path_bc70582/RUN.md), [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) |
| DBA-4 | Sealed archives: per-extent SHA-256, manifest chained to the previous seal, verify on attach | done 2026-12-09 | Verified [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) |
| DBA-5 | Partition split by sub-category on size cap | done 2026-12-09 | Verified [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) |
| DBA-6 | Rust executor for `dbrt-cnb-tree-v1` + export catdb to that kind | done 2026-12-09 | Verified [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) **Not connected yet (2026-12-26):** only tests use this module ([list](../qa/unused-modules-2026-12-26.md)). |
| DBA-7 | MoE expert extents executed from `.dbrt` (arena stage B): container and one layer's executor (`dbrt_moe.rs`); `nexus-runtime` does not open such files yet | done 2026-12-09 | Verified [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) |
| DBA-8 | Partitions and catalog as `.nxm` v2 segments | done 2026-12-09 | Verified [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) **Not connected yet (2026-12-26):** only tests use this module ([list](../qa/unused-modules-2026-12-26.md)). |
| DBA-9 | Category adapters (LoRA per category) | done 2026-12-16 | `CategoryLoRaDelta`, `train_category_lora`, `CategoryAdapterRegistry` in `crates/nexus-runtime/src/category_adapters.rs` (`dba9_category_lora_improves_category_eval_without_cross_talk` passed) |
| DBA-10 | Research-cache learning as signed `.nxu` deltas | done 2026-12-16 | `learn_research_cache_nxu` in `crates/nexus-runtime/src/category_adapters.rs` (`dba10_research_cache_signed_nxu_delta_verifies_and_improves_eval` passed) |
| DBA-11 | Read-only public snapshot endpoint + remote partitions | done 2026-12-09 | Verified [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) |
| DBA-12 | Database-server model runtime study | done 2026-12-09 | [DBA-12 study](../research/dba12-server-runtime-study.md), [`2026-12-09_105053Z_dba12-server-study_bc70582`](../../HistoryTest/runs/2026-12-09_105053Z_dba12-server-study_bc70582/RUN.md) |
| DBA-13 | Chat-quality eval of routed context on a real model (PC) | not started | Answer quality with and without routed context, archived |
| DBA-14 | Site learning: "learn this site" into a catdb with per-site refresh windows, polite background crawl, provenance ([feature](../features/site-learning.md); follow-ups SL-1..10 there) | done (SL-0, 2026-12-08) | HistoryTest runs `2026-12-08_215143Z`, `215209Z`, `215319Z` (sitelearn) |
| DBA-16 | Embodied intelligence databases: screen atlas, task ledger, code graph, MCP server, Part 2 faculties ([EMB plan](EMBODIED-INTELLIGENCE-DB-PLAN.md)) | done 2026-12-09 (`EMB-0..34` cloud done; `EMB-40..47` P2P / `EMB-PC-*` PC) | HistoryTest `2026-12-09_044515Z_embodb_2a887d0`, `2026-12-09_205840Z_emb-part2_dd4a5f1` |
| DBA-15 | Experience memory: learn from failures, clear raw errors once learned ([LRN plan](DB-SELF-LEARNING-PLAN.md)) | done 2026-12-09 (`LRN-0..12` cloud done; `LRN-13` PC-only) | HistoryTest `2026-12-09_041349Z_catdb_ee6d939` |

## 8. Threat model (short)

| Threat | Control | Reference |
|---|---|---|
| Hostile or tampered partition / archive | Magic + schema checks, SHA-256 per extent, chained manifest, refuse on mismatch | CWE-20, CWE-345, NIST SI-7 |
| Poisoned teach / research content | Teach is local and authenticated; imported partitions quarantined; public endpoint read-only | CWE-20, OWASP LLM03 |
| Query text reaching SQL | Parameters only; identifiers from fixed allow-lists; FTS query built from tokens of `[a-z0-9]` | CWE-89 |
| Resource exhaustion from huge stores or prompts | Caps on prompt bytes, partitions opened, extents read per query, archive size | CWE-400 |
| Personal data in shared partitions | Partitions marked private by default; export refuses private partitions | CWE-359, NIST AC-3 |
| Vulnerable store dependencies | pgvector 0.6.0 used in the benchmark is affected by CVE-2026-3172 (parallel HNSW build overflow): benchmark-only, local socket, single user; any server use needs a fixed pgvector | NIST RA-5, SI-2 |
