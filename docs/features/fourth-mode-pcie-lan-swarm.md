# Fourth mode: PCIe valve, placement map, waterfall cache, LAN swarm (Domains I-II)

Built 2026-12-12 in `crates/nexus-runtime/src/fourth_mode_pcie.rs` (opt-in; nothing in the default runtime path calls it).

## 1. Overview
Four pieces of Domains I and II that sit next to a GPU or the LAN but can be checked without a GPU:
CAP-022 and grid column 6 (PCIe congestion valve and host-CPU fallback), CAP-021 (NUMA-aware CPU + iGPU + dGPU + NPU
placement), grid topic 9 (CAP-741..760, VRAM-L1 / DRAM-L2 / NVMe-L3 waterfall cache) and CAP-057 (parallel LAN swarm
sweeping with a Merkle-CRDT ledger merge).

## 2. How it works
- **Valve.** `CongestionValve` smooths the DMA queue latency (EMA, alpha 0.5). Above 2 ms it routes cold cells to the
  host; it returns to the device only below 1 ms (hysteresis). `execute_cold_cell` computes `y = cell . x` and counts link
  bytes: the device route moves the whole cell, the host route moves only `d_model * 2` bytes (f16 output vector).
  `PcieLink` parses sysfs link speed and width (gen 4 x16 = 31.5 GB/s).
- **Placement.** `plan_placement`: attention to dGPU (else iGPU, else CPU), SSM scans to NPU (else iGPU, else CPU), cold
  cells to every CPU NUMA node by home node (`cell % nodes`). `run_layer_parallel` runs all engines at once.
- **Waterfall.** `WaterfallCache`: exclusive tiers, heat = velocity x (1 + hits), promotion only past a colder resident,
  `clamp_to_free_pages` shrinks the DRAM tier to free 4 KiB pages. Cold tier is a trait (`FileColdStore` = NVMe files).
- **LAN swarm.** `plan_lan_partition` makes contiguous weighted ranges (600 slices on 3 equal nodes = 1..200 / 201..400 /
  401..600). Each node writes its own `SweepAuditLedger`. `LedgerExport` rows are keyed by content hash, so `merge` is a
  set union (commutative, associative, idempotent). `serve_export` / `fetch_export` move one frame
  (`u64 length | SHA-256 | JSON`) over TCP.

## 3. How it is secure
CWE-20: sysfs text and probe readings are allow-listed; a NaN or negative reading fails closed to the host route.
CWE-770: peer frames are capped at 64 MiB before allocation. CWE-345: digest checked before parsing and every row key
re-derived. CWE-22: cold files are named from a `u32` only. NIST SC-5, SI-7, SI-10. No GPU device is created (owner
rule 2026-12-01, `docs/security/gpu-safety-rules.md`). Formal compliance needs an assessment.

## 4. How to use it
Library API only (`nexus_runtime::fourth_mode_pcie`). Tests: `cargo test -p nexus-runtime --test fourth_mode_pcie_caps`
and `--test fourth_mode_swarm_sweep_caps`.

## 5. Dependencies
No new crates. f16 conversion is written out in the module and checked against known bit patterns.

## 6. Limitations and what a tick means
The DMA probe, the VRAM tier and the iGPU / dGPU / NPU engines are traits driven by scripted stand-ins that run the same
math on the CPU. A tick means the logic matches an independent reference at unit scale. Real driver counters, real VRAM
and real adapters are PC check FM-PC-33. **Still open:** CAP-781..800 (WebGPU storage-buffer topic) and every deep-grid
column 16 (WebGPU co-execution): they need a WebGPU adapter and the owner's yes.

## 6b. Grid topic 11: WebGPU storage-buffer page mapping (CAP-781..800, built 2026-12-12, ticks after the PC pass)
`src/fourth_mode_webgpu_paging.rs`, written after the owner said yes to GPU work. 4 KiB pages go into a host-visible
`MAP_WRITE` upload buffer, then they are copied into slots of one device storage-buffer page pool. A WGSL kernel reads
them through a page table (logical page to slot), so cells are never repacked. `PageTable` uploads only missing pages
and reuses slots LRU-first, but never evicts a page that the current request needs.

GPU safety (docs/security/gpu-safety-rules.md):
- It does nothing unless `NEXUS_GPU_CELLS=1` is set and a hardware adapter exists. `NEXUS_GPU_ADAPTER` picks an
  adapter by name.
- Adapters come from `gpu_safety`, and one job runs at a time.
- Each submission is capped at 1 Mi words.
- Waits are bounded at 1.5 s.
- A cancel flag is checked between submissions, and nothing is retried after a GPU error.

This is not a DMA-BUF import (wgpu cannot do one). The test `grid_781_webgpu_paging` is `#[ignore]` in the cloud and
runs on the PC (FM-PC-33). `webgpu_page_table_logic_and_opt_in` checks the table and the opt-in without a GPU.

## 6c. Real-hardware checks (PC)
`tests/fourth_mode_pcie_pc.rs` holds three PC-only tests:
- CAP-021 runs the placement on the real adapter list.
- CAP-022 runs the valve on real GPU round-trip latency.
- Grid topic 9 runs the waterfall cache with a VRAM L1 tier. That tier is `GpuTier`, which implements the cache's
  `DeviceTier` trait; `HostTier` is the cloud stand-in.

## 7. Troubleshooting
A hang in `cap021_...` means engines are not running concurrently (the test waits 2 s for all four, then fails).

## 8. Test evidence
See the run linked from `docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md` for the latest evidence run.
