# **NEXUS Engine: Master Roadmap & Actionable Task Backlog**

> **Deprecated / Reconciled Snapshot (2026-12-02):** This historical root copy is **superseded** by the maintained specification [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md) (where all 20 tasks `0.1`–`5.3b` are completed) and active modular plans linked from [`docs/roadmap/MASTER-UNIFIED-ROADMAP.md`](docs/roadmap/MASTER-UNIFIED-ROADMAP.md). Checkboxes below were reconciled on `2026-12-02` against shipped code and archived verification runs (`HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`, `2026-12-02_204705Z_security-tier5_4eb55d3`, `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`, `2026-12-02_205324Z_runtime_4eb55d3`).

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
- [x] **Task 0.1**: Initialize local Git monorepo (`nexus-engine`) with Cargo workspace (`crates/`) and Node/TypeScript workspace (`packages/`). *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md); verified in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*  
- [x] **Task 0.2**: Build `benchmarks/baseline-runner` to measure vanilla Ollama `/api/chat` with 20 MCP tool schemas loaded (recording prompt tokens, TTFT, tokens/sec, RAM/VRAM usage, and redundant tool calls). *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md); verified via `T3-20`, `T4-09` in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*

---

# **Phase 1: Track 1 Core — Ollama Proxy, SQLite State & Data Airlock (v0.1 MVP)**

**Goal:** Intercept Ollama traffic, strip bulky tool outputs via the Data Airlock, and maintain a clean \~500-word Working Memory window.

- [x] **Task 1.1 (`crates/nexus-store`)**: Implement embedded SQLite initialization with tables for `artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, and `tool_cards` (with FTS5 full-text search enabled). *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md); verified in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*  
- [x] **Task 1.2 (`crates/nexus-proxy`)**: Build the Rust `axum` HTTP/SSE reverse proxy listening on `localhost:11435` and forwarding inspected/packed payloads to Ollama on `localhost:11434`. *(Completed & reconciled 2026-12-02 — verified in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3` and `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3` `11/11` PASS.)*  
- [x] **Task 1.3 (`crates/nexus-airlock`)**: Build the Data Airlock interceptor that catches MCP tool outputs \>250 tokens, writes raw data to `artifacts`, and generates a \~30-token structural Concept Map (JSON keys, line counts, section headers, and `artifact_id`). *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md); verified in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*  
- [x] **Task 1.4 (`crates/nexus-packer`)**: Implement the Context Packer and virtual tools (`artifact.query` and `memory.recall`) so the Ollama model can inspect specific slices of stored artifacts on demand. *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md); verified in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*

---

# **Phase 2: Track 1 MCP Gateway — Tool Engrams, Hybrid Router & Caching (v0.2)**

**Goal:** Eliminate the 10,000-token MCP "Prompt Tax" by indexing MCP servers into Tool Engrams and exposing only the top-k tools per turn.

- [x] **Task 2.1 (`packages/mcp-gateway`)**: Build the TypeScript MCP host manager that connects to configured MCP servers, extracts their JSON schemas, and compiles them into compact `ToolCard` records. *(Completed & reconciled 2026-12-02 — verified in `HistoryTest/runs/2026-12-02_204705Z_security-tier5_4eb55d3` and `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3` `11/11` PASS.)*  
- [x] **Task 2.2 (`crates/nexus-store`)**: Implement hybrid Tool Routing (FTS5 BM25 \+ lightweight local embedding cosine similarity via Ollama's `/api/embed` or ONNX MiniLM) to rank top 3–5 tool cards per user prompt. *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md); verified in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*  
- [x] **Task 2.3 (`crates/nexus-proxy`)**: Implement lazy schema expansion and exact/semantic caching for read-only MCP tool calls (with TTL and failure-memory loop prevention). *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md); verified in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*

---

# **Phase 3: Track 1 Task State Graph & Working Memory Scrubber (v0.3)**

**Goal:** Prevent context bleed and "lost-in-the-middle" hallucinations during long multi-step coding or research workflows.

- [x] **Task 3.1 (`crates/nexus-packer`)**: Build the Working Memory Scrubber that detects completed subgoals, collapses multi-turn tool call/observation chains into a single verified `Fact` node in the Task Graph, and flushes the raw turns from active context. *(Completed & reconciled 2026-12-02 — verified via `T3-05`, `T3-06`, `T4-01` in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*  
- [x] **Task 3.2 (`crates/nexus-packer`)**: Lock prompt prefix ordering (System Instructions \-\> Goal/Constraints \-\> Stable Task Graph Slice \-\> Dynamic Working Memory) to maximize Ollama KV-cache reuse across turns. *(Completed & reconciled 2026-12-02 — verified via `T3-06` in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*  
- [x] **Task 3.3 (`crates/nexus-proxy`)**: Add the Verifier check that validates tool arguments against the full MCP schema before execution and requires provenance pointers (`source_artifact_id`) on summarized facts. *(Completed & reconciled 2026-12-02 — verified via `T3-12` in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3` and `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`.)*

---

# **Phase 4: Track 2 Foundation — Universal IR Inspector & Ternary Micro-Models (R\&D Stage 1\)**

**Goal:** Begin building the NEXUS Weight Compiler in parallel without blocking Track 1, using Track 1's internal summarization/routing needs as the first testbed.

- [x] **Task 4.1 (`crates/nexus-ir`)**: Build a zero-copy `memmap2` file inspector in Rust that reads `.gguf` and `.safetensors` headers, outputting a unified `.nexus-ir` JSON/binary manifest of layers, tensor shapes, and attention head layouts. *(Completed & reconciled 2026-12-02 — verified via `T3-17`, `T3-18` in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*  
- [x] **Task 4.2 (`research/weight-compiler`)**: Write a Python calibration & SVD/Ternary quantization script that converts a small 1B–3B dense helper model's linear layers into 1.58-bit ternary states (`-1, 0, +1`) with layer-by-layer cosine similarity validation. *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md); note per `UNX-DOC-12` that `research/weight-compiler` performs report-only SVD analysis and Absmean post-training quantization without a calibration/distillation dataset.)*  
- [x] **Task 4.3 (`crates/nexus-ternary-kernels`)**: Implement a portable CPU (SIMD AVX2/NEON) and `wgpu` ternary addition/subtraction matrix kernel to run the distilled helper model for NEXUS Airlock summarization and Tool Routing. *(Completed & reconciled 2026-12-02 — verified via `T3-18`, `T3-19` in `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`.)*

---

# **Phase 5: Track 2 Scale-Up — 3D Sparse Concept Graph & Dynamic Micro-Routing (R\&D Stage 2\)**

**Goal:** Extend weight conversion to full-scale models with dynamic pathway routing.

- [x] **Task 5.1 (`research/weight-compiler`)**: Record activation sparsity profiles across coding, math, and tool-use prompts to cluster MLP/FFN neurons into functional domain blocks. *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md) and `NNS-0`..`NNS-3` in `docs/roadmap/NEURO-SYNAPTIC-PLAN.md`.)*  
- [x] **Task 5.2 (`crates/nexus-ir`)**: Restructure compiled model files into paged concept blocks that can be streamed on-demand from NVMe/RAM via the CPU Lookahead Router (targeting 5%–15% active parameter execution per token). *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md) Task 5.2, `nexus-runtime`, `RCR-1`..`RCR-6`, and `NNS-9`.)*  
- [x] **Task 5.3 (`benchmarks/`)**: Full comparative evaluation of NEXUS-CT \+ NEXUS-Compiler against baseline Ollama across token cost, latency, RAM footprint, and task completion accuracy. *(Completed & reconciled 2026-12-02 — see [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md) Tasks 5.3a/5.3b; archived real-model runs in `HistoryTest/runs/2026-11-28_134857Z_w4-benchmarks_3534a17`, `2026-11-29_060000Z_ollama_df7b3cf`, `2026-12-01_160040Z_runtime-cube_2d137b9`, `2026-12-02_063600Z_runtime-nns-elastic-real_6895482`, and `2026-12-02_204405Z_e2e_4eb55d3`; `600B @ 100 tok/s` stays honestly `NOT_FEASIBLE_ON_THIS_PROFILE`.)*

