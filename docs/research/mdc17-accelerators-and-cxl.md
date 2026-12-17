# Research: Data-Centre Accelerators and Very Large RAM (`MDC-17`)

Dated: `2026-12-17`

## Scope
Evaluates what non-desktop accelerators (Google Cloud TPU, AWS Inferentia/Trainium, Intel Gaudi) and very large memory tiers (transparent/explicit huge pages, CXL 3.0 memory expanders) would require in NEXUS Engine, and whether any current user workload needs them.

## Findings
1. **Data-centre accelerators (TPU / Inferentia / Gaudi):** None expose a stable, portable Rust compute runtime today; all depend on vendor C++ compiler stacks (XLA / Neuron / Habana SynapseAI). Under `ALR-D3`/`ALR-D4`, any future support belongs in an isolated `ALR` alternative-engine adapter rather than `nexus-runtime`.
2. **Huge pages & CXL memory tiers:** Linux `MADV_HUGEPAGE` / Windows `MEM_LARGE_PAGES` reduce TLB misses for 30B+ active weight slabs, while CXL memory expanders behave as higher-latency NUMA nodes already covered by `MDC-3` NUMA-aware pools and `NXDB-3` tier placement (`DeviceProfile` latency + strain guard).
3. **Decision:** Keep data-centre accelerators deferred (no local hardware, no user demand); handle CXL/large-RAM tiers through existing `MDC-3` and `nxdb plan` tiering.
