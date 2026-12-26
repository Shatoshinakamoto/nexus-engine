# `.dbrt` store benchmark: ten database engines, with and without category routing (2026-12-08)

Plan item `DBA-0` of [DBRT-ARCHITECTURE-PLAN.md](../roadmap/DBRT-ARCHITECTURE-PLAN.md). Harness:
[`scripts/dbrt_store_bench.py`](../commands/dbrt-store-bench.md). Evidence: the HistoryTest runs listed in §7.

> **Update 2026-12-26:** `CatDb::context` no longer filters by route. Using the route as a hint keeps the recall of a full
> search and part of the topical gain: [infinity-and-icm-video-study.md](infinity-and-icm-video-study.md), section 5.

## 1. Question

A `.dbrt` category model reads, for each prompt, the passages, postings and vectors of the categories its router
picks. Two questions follow:

1. **Does routing work?** Does reading only the routed categories keep quality while reading less?
2. **Which engine should hold the store?** Compare latency, RAM, disk and quality on the same data and queries.

The owner's rule (2026-12-06) applies: build only what a benchmark shows is a real improvement.

## 2. Plan

| Item | Choice | Why |
|---|---|---|
| Data | 20 Newsgroups "by-date" (SHA-256 pinned): 11,314 training posts cut into **23,675 passages** of ~120 words, each labelled with a 3-level path (6 categories > 11 sub-categories > 20 leaves). The same data and taxonomy as nexus-catdb and the arena CatDB/dbrt prototypes | Real text with real categories, so routing and quality can be scored |
| Vectors | 128-d LSA (TF-IDF + truncated SVD), unit length | The same vectors for every vector engine; no model download |
| Router | Multinomial naive Bayes over passage token counts, the nexus-catdb method | What the shipped catdb does today |
| Known-item queries (400) | 16 tokens from a stored passage, 25% dropped, order shuffled; the passage itself is the answer → recall@1, recall@10 | "Find the exact fact I taught" |
| Topical queries (400) | The first 160 words of an unseen test post; passages of the same leaf count as relevant → precision@10 | "Bring related context for this prompt" |
| Modes | `full` (search everything), `route1` (top-1 leaf only), `route2` (top-2 leaves), `gated` (route to the top-1 leaf only when the router's margin passes a threshold calibrated on 400 *other* test posts for 95% precision; else search everything) | The `.dbrt` hypothesis and the fix for its failure mode |
| Engines | SQLite FTS5 (one file); SQLite FTS5 partitioned (one file per leaf, the Ledger-SQLite pattern); sqlite-vec; DuckDB (fts + array cosine); RocksDB and LMDB (BM25 postings + per-leaf vector blocks as values); mmap extents (NEXUS-style aligned file); Tantivy; LanceDB (FTS + vector); PostgreSQL 16 (tsvector GIN + pgvector HNSW) | Every engine family the coordinator listed, plus the two that are closest to NEXUS's own file layout |
| Measures | p50/p95 latency per query, recall/precision, disk bytes, build time, RAM added by opening and querying the store (fresh process; for PostgreSQL also the server processes), first query after evicting the store's file pages (POSIX_FADV_DONTNEED) | Latency, RAM, disk and quality, as asked |
| Scale | A second run with 8× the passages (189,400; near-duplicate copies, 30% of words dropped) for cost only | Does cost grow with data, and does routing hold the cost down? |
| Machine | Cloud VM, 4 vCPU, 15 GiB RAM, Python 3.13.18, SQLite 3.53.1, DuckDB 2.0.1, rocksdict 0.3.29, LMDB 3.0.0, LanceDB 0.42.1, Tantivy 0.27.0, sqlite-vec 0.1.9, PostgreSQL 16.16, pgvector 0.6.0 | Versions are recorded in every result file |

Same rules for every engine: the same tokenizer and queries, k = 10, one engine per process, a cold open, then warm
queries.

## 3. Results at 1× (23,675 passages)

Router accuracy: top-1 leaf 87% (known-item) / 75% (topical); top-2 93% / 86%. The gate routed 74% of known-item and
58% of topical queries; the rest searched everything.

### 3.1 Text search (BM25 or engine-native ranking)

| Engine | full p50 ms | route1 p50 | gated p50 | full R@1 | gated R@1 | route1 R@1 | full P@10 | gated P@10 | route1 P@10 | disk MB | query RAM MB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Tantivy | 0.32 | 0.21 | **0.17** | 0.955 | 0.935 | 0.833 | 0.545 | 0.697 | 0.75 | **5.2** | 12.8 |
| LMDB postings | 1.03 | 0.30 | 0.43 | 0.953 | 0.927 | 0.825 | 0.548 | 0.698 | 0.75 | 64.1 | 78.2 |
| mmap extents | 1.13 | 0.30 | 0.42 | 0.953 | 0.927 | 0.825 | 0.548 | 0.698 | 0.75 | 67.7 | 143.2* |
| RocksDB postings | 1.55 | 0.80 | 0.65 | 0.953 | 0.927 | 0.825 | 0.548 | 0.698 | 0.75 | 37.5 | 32.7 |
| SQLite FTS5 partitioned | 10.6 | **0.74** | 1.74 | 0.95 | 0.935 | 0.833 | 0.352† | 0.656† | 0.75 | 17.5 | 9.3 |
| SQLite FTS5 one file | 7.34 | 9.21 | 7.49 | 0.953 | 0.932 | 0.83 | 0.549 | 0.699 | 0.75 | 20.0 | **2.8** |
| LanceDB FTS | 7.24 | 3.63 | 3.62 | 0.95 | 0.927 | 0.825 | 0.551 | 0.698 | 0.75 | 23.2 | 476.4 |
| DuckDB fts | 40.9 | 43.4 | 44.3 | 0.95 | 0.932 | 0.825 | 0.547 | 0.698 | 0.75 | 21.8 | 150.5 |
| PostgreSQL tsvector | 115.4 (p95 1,298) | 12.5 | 35.9 | 0.94 | 0.917 | 0.818 | 0.446 | 0.667 | 0.75 | 86.0 | 160.3 (server + client) |

\* The Python dict index and BM25 statistics dominate this number; a Rust reader keeps the index in the file.
† Partitioned BM25 scores come from per-file statistics, so merging all 20 files in `full` mode ranks worse. That
mode is the wrong way to use a partitioned store; `gated` falls back to it for 26-42% of queries, which costs P@10.

### 3.2 Vector search (128-d LSA, cosine)

| Engine | full p50 ms | route1 p50 | gated p50 | full R@10 | gated R@10 | full P@10 | gated P@10 | route1 P@10 | query RAM MB |
|---|---|---|---|---|---|---|---|---|---|
| LMDB blocks | 0.33 | **0.044** | 0.076 | 0.718 | 0.812 | 0.446 | 0.656 | 0.75 | 78.2 |
| mmap extents | 0.33 | 0.045 | 0.09 | 0.718 | 0.812 | 0.446 | 0.656 | 0.75 | 143.2* |
| RocksDB blocks | 17.4 | 0.28 | 0.77 | 0.718 | 0.812 | 0.446 | 0.656 | 0.75 | 32.7 |
| sqlite-vec | 6.18 | 0.40 | 0.49 | 0.718 | 0.812 | 0.446 | 0.657 | 0.75 | **0.9** |
| PostgreSQL pgvector HNSW | 1.59 | 1.75 | 1.53 | 0.698 | 0.757 | 0.447 | 0.642 | **0.714** | 160.3 |
| DuckDB array cosine | 13.4 | 3.83 | 4.52 | 0.718 | 0.812 | 0.446 | 0.657 | 0.75 | 150.5 |
| LanceDB (exact) | 10.2 | 4.70 | 5.92 | 0.718 | 0.812 | 0.446 | 0.657 | 0.75 | 476.4 |

### 3.3 What 1× shows

1. **Routing works, and the gate is the right default.** Topical precision@10 rises from 0.55 (search everything) to
   0.75 (routed). Routing alone loses exact recall: R@1 0.95 → 0.83, because the router is wrong on 13% of
   known-item queries. The calibrated **gate keeps R@1 at 0.93 and R@10 at 0.975 while lifting P@10 to 0.70**,
   with every engine. For vectors the gate helps both: R@10 0.718 → 0.812, because routing removes off-topic
   look-alikes. → Build `DBA-1`.
2. **Partitioning pays only when the routed query opens just its partitions.** In one SQLite file, filtering by a
   category column made routed search *slower* (9.2 ms vs 7.3 ms), because FTS5 still scores every match. With one
   file per leaf (the Ledger-SQLite split) routed search took 0.74 ms, **12× faster** at the same quality. → Build
   `DBA-2` with per-partition files, not a category column.
3. **Fast read path:** Tantivy for text (0.17-0.32 ms, the smallest disk at 5.2 MB) and aligned blocks read
   through mmap or LMDB for vectors (0.044 ms routed). These are 20× or more faster than the one-file SQL engines.
   The mmap and LMDB numbers include Python scoring overhead, so `DBA-3` re-measures them in Rust before choosing.
4. **SQLite stays the catalog.** It uses the least RAM (0.9-9.3 MB), is ACID, and is one portable file. FTS5
   partitioned is good enough when Tantivy is not wanted.
5. **Not chosen for the embedded runtime:**
   * PostgreSQL: text search 115 ms p50 and 1.3 s p95. Its filtered HNSW lost precision under routing (0.714 vs
     0.75 for every exact engine), a known effect of filtering after an approximate graph search. pgvector 0.6.0
     is also affected by CVE-2026-3172.
   * DuckDB: BM25 at 41-44 ms. It is an analytics engine.
   * LanceDB: fast, but 476 MB of RAM to open a 23 MB table.

   PostgreSQL remains a candidate for the server runtime (DBA-12), where concurrency and administration matter
   more.

## 4. Results at 8× (189,400 passages, cost only)

Router: top-1 88% / 73.5% (known / topical). The gate routed 66% / 50% of queries. Quality columns are not
meaningful here (near-duplicate copies), so only cost is shown. "×1→×8" is how much the p50 grew with 8× the data.
PostgreSQL was not run at 8× (§6).

| Engine | Kind | full p50 ms (×1→×8) | route1 p50 ms (×1→×8) | gated p50 ms | routed speed-up at 8× | disk MB | query RAM MB (×1→×8) | build s | cold 1st ms |
|---|---|---|---|---|---|---|---|---|---|
| Tantivy | text | 0.86 (×2.7) | 0.44 (×2.1) | 0.54 | 2.0× | **25.1** | 31.5 (12.8) | 7.4 | 7.0 |
| mmap extents | text | 4.64 (×4.1) | 0.64 (×2.1) | 1.30 | 7.3× | 292.6 | 377.9 (143.2)* | 24.4 | 5.3 |
| LMDB postings | text | 5.03 (×4.9) | 0.71 (×2.4) | 1.63 | 7.0× | 328.5 | 344.7 (78.2)* | 25.3 | 5.2 |
| RocksDB postings | text | 5.43 (×3.5) | 1.63 (×2.0) | 1.97 | 3.3× | 249.2 | 43.7 (32.7) | 27.0 | 3.0 |
| LanceDB FTS | text | 8.38 (×1.2) | 5.24 (×1.4) | 5.62 | 1.6× | 145.7 | 585.0 (476.4) | 6.2 | 21.2 |
| SQLite FTS5 partitioned | text | 53.8 (×5.1) | **3.95 (×5.3)** | 12.4 | **13.6×** | 120.4 | 29.3 (9.3) | 6.0 | 89.0 |
| SQLite FTS5 one file | text | 50.5 (×6.9) | 58.1 (×6.3) | 54.2 | none (0.87×) | 98.9 | **1.1** (2.8) | 6.7 | 52.0 |
| DuckDB fts | text | 90.2 (×2.2) | 95.0 (×2.2) | 98.7 | none | 172.3 | 245.8 (150.5) | 415.7 | 74.1 |
| mmap extents | vector | 1.98 (×6.0) | **0.167** (×3.7) | 0.34 | 11.9× | (same store) | | | |
| LMDB blocks | vector | 2.30 (×7.0) | 0.159 (×3.6) | 0.36 | 14.5× | (same store) | | | |
| sqlite-vec | vector | 42.8 (×6.9) | 2.40 (×6.0) | 3.51 | **17.8×** | 102.8 | **0.9** (0.9) | 2.7 | 103.9 |
| DuckDB array cosine | vector | 47.6 (×3.6) | 6.30 (×1.6) | 8.63 | 7.6× | (same store) | | | |
| LanceDB exact | vector | 111.4 (×10.9) | 5.80 (×1.2) | 7.82 | 19.2× | (same store) | | | |
| RocksDB blocks | vector | 129.7 (×7.5) | 2.08 (×7.5) | 5.25 | 62× | (same store) | | | |

\* Python dict index and BM25 statistics held in RAM by the harness. A Rust reader would keep them in the file.

### 4.1 What 8× shows

1. **Routing holds cost down as data grows.** Searching everything got 3-11× slower with 8× the data. Routed search
   grew less for most engines (Tantivy ×2.1, extents ×2.1, LMDB ×2.4, LanceDB ×1.2). The exceptions, sqlite-vec
   and RocksDB, still answered 18× and 62× faster routed than unrouted. At 8× a routed query is 2-62× faster than
   searching everything, and the gap widens with data. This is the measurable core of the `.dbrt` idea.
2. **Ledger-SQLite style partition files keep their 12-14× lead at scale** (3.95 ms vs 58.1 ms routed). A category
   column in one SQLite file still gives no speed-up.
3. **SQLite and sqlite-vec RAM did not grow with the data** (0.9-1.1 MB after queries for a 99-103 MB store; the
   partitioned store 29 MB with 20 files open). These are the engines whose memory stays flat when the data is far
   larger than RAM. RocksDB grew little (33 → 44 MB). LanceDB (585 MB) and DuckDB (246 MB) grew most.
4. **Tantivy stays the fastest text engine** (0.44-0.86 ms, 25 MB on disk for 189,400 passages: the most compact
   store). It is a Rust library, so it can be linked into the runtime without a server.
5. **RocksDB is a poor fit for big vector blocks** (130 ms full: one 100 MB value per read). LSM trees suit many
   small postings, not large extents. DuckDB's BM25 got no benefit from routing; its build took 416 s.


## 5. Decision

| Decision | Backed by |
|---|---|
| Gate on by default when routing is enabled (`DBA-1`) | §3.3 (1): R@1 0.93 vs 0.83, P@10 0.70 vs 0.55 |
| Partitions as separate files, opened on demand, hot/warm/archive tiers (`DBA-2`, Ledger-SQLite pattern) | §3.3 (2): 12× faster routed SQLite search; §4.1 (1-3): 13.6× at 8×, flat RAM |
| SQLite for catalog, edits, research cache and provenance (already shipped) | §3.3 (4) |
| Hot path candidates Tantivy (text) and aligned extents / LMDB (vectors, postings); pick in Rust (`DBA-3`) | §3.3 (3), §4.1 (4) |
| No PostgreSQL, DuckDB or LanceDB in the embedded runtime | §3.3 (5) |

## 6. Limitations

* **One corpus, English, 20 categories.** Real `.dbrt` stores will have deeper trees and messier labels. The router
  is the weak point: its 75% topical accuracy caps routed precision.
* **"Beyond RAM" is not measured directly.** The VM has 15 GiB of RAM and the stores are MBs. What was measured is
  that query RAM does not grow with the data routed away, plus cold first-query times after evicting the file pages.
  A 100 GB+ store run belongs on the PC (A: drive) and is listed as a PC check.
* **Python harness.** Below about 1 ms, Python overhead dominates. Rankings among the fastest engines can change in
  Rust (`DBA-3`).
* **8× copies are near-duplicates**, so quality at 8× is not meaningful; only cost is reported there.
* **PostgreSQL was skipped at 8×.** Its 1× text search (p95 1.3 s) would have run past the harness's one-hour cap.
* Exact vector search everywhere except pgvector (HNSW). At millions of vectors an approximate index will be needed;
  the arena measured product-key memory (8× faster at 1M keys, 0.86 recall@10).

## 7. Evidence

HistoryTest runs (results JSON for every engine, versions, the generated table):

* 1× (all ten engines): [`HistoryTest/runs/2026-12-08_065103Z_dbrt-store-bench_26a9373`](../../HistoryTest/runs/2026-12-08_065103Z_dbrt-store-bench_26a9373/RUN.md), verdict pass
* 8× (nine engines, PostgreSQL skipped): [`HistoryTest/runs/2026-12-08_065103Z_dbrt-store-bench_26a9373-2`](../../HistoryTest/runs/2026-12-08_065103Z_dbrt-store-bench_26a9373-2/RUN.md), verdict pass

Both runs: harness at commit `26a93730`, gitleaks 8.30.1 clean on each run folder, `history_test.py verify` clean.
An earlier 1× pass without the `gated` mode, run while the PostgreSQL start-up was being fixed, gave the same numbers
for the other modes within run-to-run noise. It is superseded by the run above and was not archived separately.
