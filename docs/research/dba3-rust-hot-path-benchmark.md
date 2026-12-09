# DBA-3 Study: Rust Hot Read Path — Single SQLite vs Partitioned SQLite vs mmap Binary Extents

Measured 2026-12-09 on release build (`cargo run --release -j 2 -p nexus-catdb --example dba3_bench`).
Evidence run: [`2026-12-09_104446Z_dba3-rust-hot-path_bc70582`](../../HistoryTest/runs/2026-12-09_104446Z_dba3-rust-hot-path_bc70582/RUN.md).

## Setup

- Synthetic corpus: **4,000 passages** partitioned across **20 hierarchical categories**, **100 benchmark queries** per mode.
- Engines compared:
  - `sqlite-one-file`: standard `.catdb` SQLite FTS5 store (baseline, 2.51 MB on disk).
  - `sqlite-partition`: one SQLite database file per category partition (20 files, 3.33 MB total).
  - `mmap-extents-bm25`: memory-mapped binary BM25 extent pack (`nexus-catdb/src/extents.rs`, 2.76 MB on disk).
  - `mmap-vec-f32` and `mmap-vec-q8`: memory-mapped dense vector slices (f32 vs symmetric int8 quantized).
- Modes: `full` (all 20 categories), `route1` (CNB router picks top category), `gated` (CNB confidence-gated top-1/top-3).

## Results

| Engine | Mode | p50 latency | p95 latency | Recall@5 |
|---|---|---:|---:|---:|
| `sqlite-one-file` | `full` | 7,537.2 us | 9,286.5 us | 0.87 |
| `sqlite-partition` | `full` | 347,492.8 us | 375,490.1 us | 0.76 |
| **`mmap-extents-bm25`** | **`full`** | **777.8 us** | **1,811.3 us** | **1.00** |
| `sqlite-one-file` | `route1` | 4,161.4 us | 5,632.7 us | 1.00 |
| `sqlite-partition` | `route1` | 33,717.1 us | 36,140.2 us | 1.00 |
| **`mmap-extents-bm25`** | **`route1`** | **501.4 us** | **602.2 us** | **1.00** |
| `sqlite-one-file` | `gated` | 4,178.1 us | 5,236.6 us | 1.00 |
| `sqlite-partition` | `gated` | 50,498.8 us | 56,353.5 us | 0.87 |
| **`mmap-extents-bm25`** | **`gated`** | **504.3 us** | **668.4 us** | **1.00** |

Dense vector scan (`route1` top-1 partition routing vs full linear scan):
- `mmap-vec-f32`: full `426.2 us` vs `route1` `22.2 us` (**19.2x speedup**)
- `mmap-vec-q8`: full `446.1 us` vs `route1` `22.2 us` (**20.1x speedup**)

## Conclusion & Decision

1. **Multi-file partitioned SQLite (`sqlite-partition`) loses badly** on full/gated fan-out due to opening and querying 20 separate SQLite files (347 ms full p50 vs 7.5 ms in a single SQLite file).
2. **`mmap-extents-bm25` wins decisively**: 9.7x faster full-corpus p50 (`777.8 us` vs `7,537.2 us`) and 8.3x faster `route1` p50 (`501.4 us` vs `4,161.4 us`) at identical `1.00` recall@5, with only a 10% disk overhead (2.76 MB vs 2.51 MB).
3. Routed dense vector search cuts query cost by **19.2x–20.1x** (`22.2 us` p50), confirming hierarchical CNB routing + `mmap` extent packs as the production Rust hot read path (**built** in `crates/nexus-catdb/src/extents.rs`).

## Limits

- Measured on 4,000 synthetic passages across 20 categories on the cloud VM; multi-million-passage cold-page behaviour on NVMe/HDD targets remains a PC validation item (`DBA-13..16`).
