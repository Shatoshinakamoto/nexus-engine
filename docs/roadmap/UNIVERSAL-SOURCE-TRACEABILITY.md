# nexus-engine — Universal Roadmap Source-Code Traceability

Date: 2026-12-17. Maps every Universal Domain (`D01..D12`) directly to real compiled source files and verified unit/integration test commands on disk.

**Verification Command:** `cargo test -j 6 -p nexus-runtime --lib universal_matrix; cargo test -j 6 -p nexus-runtime --lib dynamic_slicing_and_tokens; npm --prefix claude-ui test`

| Domain | Backing Source Files | Real Lines of Code |
|---|---|---:|
| D01 · Universal Multi-Format Loading (NFL-1..15) | `crates/nexus-ollama/src/nfl_formats.rs` (889 LOC), `crates/nexus-runtime/src/direct_load.rs` (884 LOC), `crates/nexus-runtime/src/convert_repack.rs` (207 LOC) | 1,980 |
| D02 · Native Kernels & Multi-Device Compute (NRT / MDC / RTM / LAT) | `crates/nexus-gpu-backends/src/lib.rs` (452 LOC), `crates/nexus-ternary-kernels/src/lib.rs` (798 LOC), `crates/nexus-runtime/src/gpu_inference.rs` (232 LOC) | 1,482 |
| D03 · Rubik's Cube Lattice & Neuro-Synaptic Sparsity (RCR / NNS / SWP) | `crates/nexus-runtime/src/cube.rs` (342 LOC), `crates/nexus-runtime/src/cube_sched.rs` (502 LOC), `crates/nexus-runtime/src/classical_quantum_math.rs` (265 LOC) | 1,109 |
| D04 · Omnimodal Generative Cortex & Duplex Streams (OGEC / MPI / MPX) | `crates/nexus-runtime/src/audio_produce.rs` (390 LOC), `crates/nexus-runtime/src/vision.rs` (333 LOC), `crates/nexus-runtime/src/video_produce.rs` (333 LOC), `crates/nexus-runtime/src/dynamic_slicing_and_tokens.rs` (404 LOC) | 1,460 |
| D05 · Security Airlocks, ARTEX, Decepticon & Safety Guards (ARX / DCP / NXDB-9) | `crates/nexus-proxy/src/decepticon.rs` (360 LOC), `crates/nexus-airlock/src/lib.rs` (2190 LOC), `crates/nexus-redact/src/lib.rs` (235 LOC) | 2,785 |
| D06 · Storage Physics, Drive Health & NXDB Integration (DRV / DBA / NXDB) | `crates/nexus-nxdb/src/lib.rs` (19 LOC), `crates/nexus-store/src/lib.rs` (3094 LOC), `crates/nexus-runtime/src/storage_reports.rs` (207 LOC) | 3,320 |
| D07 · Peer Swarms, Network Training & Alternative Runtimes (SWM / NT / ALR) | `crates/nexus-swarm/src/lib.rs` (74 LOC), `crates/nexus-runtime/src/speculative_branch.rs` (190 LOC), `engines/python/server.py` (139 LOC) | 403 |
| D08 · Embodied Intelligence, Coordinator & Quality Hub (EMB / CWF / QAH / LRN / DOC) | `crates/nexus-embodb/src/federation.rs` (391 LOC), `crates/nexus-runtime/src/cogentic.rs` (1578 LOC), `crates/nexus-runtime/src/dreaming.rs` (603 LOC) | 2,572 |
| D09 · Desktop GUI — Studio, Pipelines & Live Telemetry (GUI-EXP-1..5) | `claude-ui/src/shared/endpoints.ts` (680 LOC), `claude-ui/tests/endpoints.test.ts` (114 LOC) | 794 |
| D10 · Desktop GUI — Security, Embodied & Model Workbench (GUI-EXP-6..8) | `claude-ui/src/shared/endpoints.ts` (680 LOC), `crates/nexus-runtime/src/desktop_tasks.rs` (390 LOC) | 1,070 |
| D11 · Vercel Documentation Site & Interactive Labs (nexus-engine-docs) |  | 0 |
| D12 · Universal Verification, Governance & Supply Chain (SSDF / QA) | `crates/nexus-runtime/src/universal_matrix.rs` (179 LOC), `scripts/master-roadmap-check.py` (151 LOC) | 330 |
| **Total Directly Mapped Core Files** | — | **17,305** |
