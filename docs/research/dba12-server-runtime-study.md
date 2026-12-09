# DBA-12 Study: Database-Server Model Runtime Over Real TCP Loopback

Measured 2026-12-09 on release build (`cargo run --release -j 2 -p nexus-catdb --example dba12_server_study`).
Evidence run: [`2026-12-09_105053Z_dba12-server-study_bc70582`](../../HistoryTest/runs/2026-12-09_105053Z_dba12-server-study_bc70582/RUN.md).

## Setup

- Benchmark harness opens a real TCP listener on `127.0.0.1` (`nexus-catdb/examples/dba12_server_study.rs`) and measures two candidate database-server interaction topologies:
  1. **Per-prompt retrieval RPC** (1 round-trip per prompt to fetch routed context before local generation).
  2. **Remote MoE expert server** (32 sequential layer round-trips per decoding step at batch sizes 1, 4, 16, and 32), alongside an analytical WAN overlay (`+15 ms` RTT per layer round-trip).

## Results

- **Per-prompt retrieval (1 RPC/prompt):** `p50 = 65.5 us`, `p95 = 111.9 us` (amortized over a 128-token reply = **`0.51 us/tok`**).
- **Remote 32-layer MoE decoding step (real loopback TCP):**

| Batch size | Loopback step p50 | Per-token latency | Aggregate throughput | WAN +15 ms RTT/step estimate |
|---:|---:|---:|---:|---:|
| 1 | 2.268 ms | 2.268 ms/tok | 440.9 tok/s | 482.3 ms/step |
| 4 | 2.294 ms | 0.574 ms/tok | 1,743.5 tok/s | 482.3 ms/step |
| 16 | 3.400 ms | 0.213 ms/tok | 4,705.7 tok/s | 483.4 ms/step |
| 32 | 4.155 ms | 0.130 ms/tok | 7,702.0 tok/s | 484.2 ms/step |

## Conclusion & Decision

1. **Coarse-grained per-prompt database RPCs are practically free** (`65.5 us` p50 on loopback, `0.51 us/tok` amortized) and remain responsive even across moderate LAN/WAN links.
2. **Per-layer synchronous remote expert RPCs fail completely over WAN** (~482 ms per single token at 15 ms RTT across 32 serial layer calls) and remain viable only over ultra-low-latency loopback/RDMA with large batch sizes (`batch >= 16`).
3. Architecture follows the empirical boundary: keep hot weights & mmap extents local to the executing runtime (`DBA-3`, `DBA-8`), and use coarse-grained DB/snapshot requests (`DBA-11`, `catdb_snapshot_routes.rs`) across nodes rather than fine-grained synchronous per-layer WAN calls.

## Limits

- Uses loopback TCP for protocol/framing measurement and a fixed `+15 ms` analytical RTT term for the WAN row; real PCIe/RDMA vs NVMe cold-expert paging on large MoE checkpoints requires the local PC testbed (`DBA-13..16`).
