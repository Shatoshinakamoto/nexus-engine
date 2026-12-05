# **NEXUS Engine: Master Roadmap & Actionable Task Backlog**

# **How to Use This Document**

This roadmap tracks both **Track 1 (NEXUS-CT / NEXUS-MCP Middleware for Ollama)** and **Track 2 (NEXUS Weight Compiler & Runtime)**. When starting a new development session or handing off to an execution agent thread, review the execution status and pick up the next uncompleted task item sequentially.

## **Architecture Tracks Overview**

* **Track 1 (NEXUS-CT / Middleware):** Context compression, tool engram routing, working memory state maintenance, and SQLite artifact storage sitting between clients and Ollama.  
* **Track 2 (NEXUS Compiler & Runtime):** Deep model weight quantization (1.58-bit ternary execution), dynamic parameter activation via sparse concept graphs, and custom hardware kernels.

---

# **Technical Stack & Target Baseline**

| Layer | System Component | Primary Technology |
| :---- | :---- | :---- |
| **Workspace & Monorepo** | Task Orchestration | Cargo Workspace, Node.js pnpm Workspaces, TypeScript |
| **Track 1 Core** | Middleware & Proxy | Rust (`axum`, `tokio`, `reqwest`), SQLite3 (`rusqlite` \+ FTS5) |
| **Track 1 MCP Gateway** | Tool Management | TypeScript (`@modelcontextprotocol/sdk`), ONNX Runtime / Ollama Embeddings |
| **Track 2 Compiler** | Model Conversion | Python (`torch`, `safetensors`), Rust (`memmap2`, custom binary parser) |
| **Track 2 Runtime** | Execution Engine | Rust (`wgpu` for GPU compute, AVX2/NEON SIMD for CPU kernels) |

---

# **Phase 0: Workspace Setup & Baseline Benchmark Harness**

**Goal:** Establish the cross-platform Rust \+ TypeScript monorepo and record baseline metrics on standard Ollama \+ MCP execution.

- [x] Create Google Drive project workspace (`NEXUS-Engine-Project`) and core specification documents.  
- [x] **Task 0.1**: Initialize local Git monorepo (`nexus-engine`) with Cargo workspace (`crates/`) and Node/TypeScript workspace (`packages/`). *(Verified: Cargo workspace builds & tests green; all 4 TS workspaces build & pass `npm test`.)*  
- [x] **Task 0.2**: Build `benchmarks/baseline-runner` to measure vanilla Ollama `/api/chat` with 20 MCP tool schemas loaded (recording prompt tokens, TTFT, tokens/sec, RAM/VRAM usage, and redundant tool calls). *(Verified: `baseline-runner` 6/6 tests, `T3-20`, `T4-09`, and `scripts/benchmark-http.py` / `test_benchmark_http.py`.)*  

---

# **Phase 1: Track 1 Core — Ollama Proxy, SQLite State & Data Airlock (v0.1 MVP)**

**Goal:** Intercept Ollama traffic, strip bulky tool outputs via the Data Airlock, and maintain a clean \~500-word Working Memory window.

- [x] **Task 1.1 (`crates/nexus-store`)**: Implement embedded SQLite initialization with tables for `artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, and `tool_cards` (with FTS5 full-text search enabled). *(Verified across Cargo unit tests, SQL contract tests, and E2E Tiers 1–4.)*  
- [x] **Task 1.2 (`crates/nexus-proxy`)**: Build the Rust `axum` HTTP/SSE reverse proxy listening on `localhost:11435` and forwarding inspected/packed payloads to Ollama on `localhost:11434`. *(Verified with live forwarding, streaming SSE/NDJSON, and mock fixture modes across Cargo, E2E `234/234`, and `run_gateway_proxy_integration.mjs`.)*  
- [x] **Task 1.3 (`crates/nexus-airlock`)**: Build the Data Airlock interceptor that catches MCP tool outputs \>250 tokens, writes raw data to `artifacts`, and generates a \~30-token structural Concept Map (JSON keys, line counts, section headers, and `artifact_id`), including binary magic-byte image/MIME extraction. *(Verified across Cargo tests and E2E Tiers 1–4.)*  
- [x] **Task 1.4 (`crates/nexus-packer`)**: Implement the Context Packer and virtual tools (`artifact.query`, `memory.recall`, `capability.find`, and `task.update`) so the Ollama model can inspect specific slices of stored artifacts on demand. *(Verified across Cargo tests and E2E Tiers 1–4.)*

---

# **Phase 2: Track 1 MCP Gateway — Tool Engrams, Hybrid Router & Caching (v0.2)**

**Goal:** Eliminate the 10,000-token MCP "Prompt Tax" by indexing MCP servers into Tool Engrams and exposing only the top-k tools per turn.

- [x] **Task 2.1 (`packages/mcp-gateway`)**: Build the TypeScript MCP host manager that connects to configured MCP servers, extracts their JSON schemas, and compiles them into compact `ToolCard` records. *(Verified: `96/96` MCP Gateway tests + Tier 5 `93/93` and live stdio bridge integration.)*  
- [x] **Task 2.2 (`crates/nexus-store`)**: Implement hybrid Tool Routing (FTS5 BM25 \+ lightweight local embedding cosine similarity via `/api/embed` and feature hashing) to rank top 3–5 tool cards per user prompt. *(Verified across Cargo, `nexus-cli`, and E2E Tiers 1–4.)*  
- [x] **Task 2.3 (`crates/nexus-proxy`)**: Implement lazy schema expansion and session-scoped exact caching for read-only MCP tool calls (with TTL and failure-memory loop prevention; write idempotency fails closed cleanly). *(Verified via Cargo, `T2-F13-04`, `T3-09`, `T3-10`, and `T4-04`.)*

---

# **Phase 3: Track 1 Task State Graph & Working Memory Scrubber (v0.3)**

**Goal:** Prevent context bleed and "lost-in-the-middle" hallucinations during long multi-step coding or research workflows.

- [x] **Task 3.1 (`crates/nexus-packer`)**: Build the Working Memory Scrubber that detects completed subgoals, collapses multi-turn tool call/observation chains into a single verified `Fact` node in the Task Graph, and flushes the raw turns from active context. *(Verified via Cargo and E2E `T3-05`, `T3-06`, `T4-01`.)*  
- [x] **Task 3.2 (`crates/nexus-packer`)**: Lock prompt prefix ordering (System Instructions \-\> Goal/Constraints \-\> Stable Task Graph Slice \-\> Dynamic Working Memory) to maximize Ollama KV-cache reuse across turns. *(Verified via Cargo and `T3-06`.)*  
- [x] **Task 3.3 (`crates/nexus-proxy`)**: Add the Verifier check that validates tool arguments against nested MCP JSON schemas (including local `#/...` `$ref` resolution) before execution and requires provenance pointers (`source_artifact_id`/`provenance_id`) on summarized facts. *(Verified via Cargo, `T3-12`, and Gateway integration.)*

---

# **Phase 4: Track 2 Foundation — Universal IR Inspector & Ternary Micro-Models (R\&D Stage 1\)**

**Goal:** Begin building the NEXUS Weight Compiler in parallel without blocking Track 1, using Track 1's internal summarization/routing needs as the first testbed.

- [x] **Task 4.1 (`crates/nexus-ir`)**: Build a zero-copy `memmap2` file inspector in Rust that reads `.gguf` and `.safetensors` headers, outputting a unified `.nexus-ir` JSON/binary manifest of layers, tensor shapes, and attention head layouts. *(Verified via Cargo and `T1/T2-F17`, `T3-17`, `T3-18`.)*  
- [x] **Task 4.2 (`research/weight-compiler` & `crates/nexus-ollama`)**: Write Python calibration/ternary quantization (`test_gguf_reader.py` `12/12`, `test_compile_weights.py` `3/3`) plus the native `.nexus` v1 / `.nxm` v2 `SafeTensors-NX` ternary compiler (`crates/nexus-ollama`) with cosine similarity validation. *(Verified via `T1/T2-F18` and Cargo tests.)*  
- [x] **Task 4.3 (`crates/nexus-ternary-kernels`)**: Implement portable CPU (SIMD AVX2/NEON) and `wgpu` ternary addition/subtraction matrix kernels (including grouped ternary and Mamba selective scan) with CPU fallback. *(Verified via Cargo, `T1/T2-F19`, `T3-18`, `T3-19`.)*

---

# **Phase 5: Track 2 Scale-Up — 3D Sparse Concept Graph, Fourth Mode & Comparative Benchmarks (R\&D Stage 2\)**

**Goal:** Extend weight conversion to full-scale models with dynamic pathway routing, elastic slicing, distributed execution, and Desktop Studio controls.

- [x] **Task 5.1 (`research/weight-compiler` & `crates/nexus-ollama`)**: Record activation sparsity profiles (`--calibrate --profile-sparsity`) to cluster FFN neurons into functional domain blocks and 64-D Concept Centroid dual-transposed `Micro-Cells`. *(Verified via `T3-17`, `T4-06`, and Fourth Mode Rust tests.)*  
- [x] **Task 5.2 (`crates/nexus-ir`, `crates/nexus-ollama`, `crates/nexus-runtime`)**: Restructure compiled model files into paged concept blocks with CPU Lookahead Router, native `nexus-runtime` inference server, Elastic `M x #B` Slicer, scale-agnostic Progressive Dataset/Weight Cycler (`3B`–`5.00T+`), live determined size growth beyond `600B`, and Distributed `5.00T` Swarm Coordinator. *(Verified via Cargo workspace tests, `T4-06`, `T4-07`, and `verify-fourth-mode-checklist.py` `16860/16860`.)*  
- [x] **Task 5.3a (`benchmarks/` & `packages/nexus-desktop`)**: Comparative mock & HTTP fixture benchmark harness (`baseline-runner` `6/6`, `scripts/benchmark-http.py`, `packages/nexus-cli` `8/8`, Studio Desktop UI tabs 01–08 `30/30` + `src-tauri` `2/2` + Electron `80/80` + `desktop/rust` headless `12/12`) implemented and passing all fixture/headless suites (`T3-20`, `T4-09`).  
- [x] **Task 5.3b (`benchmarks/`, `N9/M9`)**: Run and publish real-hardware throughput/slicing/concurrency benchmarks on real checkpoints (`2026-12-02` reconciled: W4 native CPU + HTTP + conformance `HistoryTest/runs/2026-11-28_134857Z_w4-benchmarks_3534a17`, size-ladder dynamic slicing up to 14.77B `2026-11-29_060000Z_ollama_df7b3cf`, W8 671B DeepSeek-V3 native run `docs/qa/real-run/w8-600b.md`, `RCR-14` Cloud + Ryzen 9 5900X concurrent serving & MoE slice report `docs/reports/20261201-rubiks-cube-benchmarks.md`, and `NNS-9` 2-bit elastic precision runs `2026-12-02_063600Z_runtime-nns-elastic-real_6895482`; additional dedicated GPU/edge hardware sweeps continue under active `RCR`/`NNS`/`NRT` plans rather than this legacy Phase 5 backlog).


