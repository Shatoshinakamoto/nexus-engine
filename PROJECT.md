# Project: NEXUS Engine (`nexus-engine`)

## Architecture

NEXUS Engine is a dual-track AI systems monorepo comprising:
1. **Track 1: NEXUS-CT / NEXUS-MCP Middleware (Model-Agnostic Production Runtime)**
   - **Data Airlock (`crates/nexus-airlock`)**: Intercepts MCP tool outputs exceeding `> 250` tokens, writes raw uncompressed payloads losslessly to SQLite (`artifacts` table), and replaces in-context tool results with a `~30-token` structural Concept Map (`artifact_id`, JSON keys, section headers, line counts, byte size). Supports structural extraction via `artifact.query(artifact_id, query)` (line slicing, JSONPath, section headers, and ReDoS-safe regex).
   - **Unified State & Hybrid Retrieval Store (`crates/nexus-store`)**: Embedded transactional SQLite engine (`rusqlite` with `bundled` + `fts5`) managing 5 core tables (`artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`), FTS5 virtual tables (`bm25()`), and float32 vector embeddings (cosine similarity). Powers hybrid `memory.recall` and top-k (`1–5`) `ToolCard` engram routing.
   - **Context Packer & Working Memory Scrubber (`crates/nexus-packer`)**: Enforces a compact active Working Memory budget (~500 words), locks deterministic KV-cache prefix ordering (`System Instructions -> Goal & Hard Constraints -> Stable Task Graph Slice -> Top Retrieved Episodic Concepts -> Top-k Tool Cards -> Dynamic Working Memory`), scrubs completed subgoals into single verified `Fact` nodes in the Task Graph, and executes the 4 built-in virtual tools (`capability.find`, `artifact.query`, `memory.recall`, `task.update`).
   - **HTTP/SSE Reverse Proxy, Cache, Failure Memory & Verifier (`crates/nexus-proxy`)**: High-speed Rust `axum` + `tokio` proxy listening on `127.0.0.1:11435` and forwarding packed requests to upstream Ollama on `127.0.0.1:11434` (`/api/chat`, `/v1/chat/completions`, `/api/embed`, `/api/tags`), with an embedded deterministic Mock Ollama mode (`--mock-ollama` / `NEXUS_MOCK_OLLAMA=1`) for headless CI/VM verification. Implements lazy schema expansion (`NEED_CAPABILITY: <tag>` / `capability.find`), exact + semantic caching exclusively for `readonly` tools (with TTL/ETag), idempotency keys for `write`/`destructive` tools, Failure Memory loop prevention, the Verifier (JSON schema argument validation, side-effect permissions, task-graph duplicate check, mandatory `source_artifact_id`/`provenance_id` on facts), and declarative multi-step workflow execution.
   - **TypeScript MCP Gateway (`packages/mcp-gateway`) & Developer CLI (`packages/nexus-cli`)**: Connects to stdio/SSE MCP servers via `@modelcontextprotocol/sdk`, validates schemas with `zod`, enforces allow-lists/rate-limits/secret redaction, and compiles verbose MCP JSON schemas into compact `ToolCard` engrams stored in `nexus-store`. `nexus-cli` provides operational CLI commands for status, tool registration/routing, task graph inspection, airlock queries, IR inspection, and benchmarking.
2. **Track 2: NEXUS Weight Compiler & Ternary Runtime (Model-Native Execution Track)**
   - **Zero-Copy Universal IR & Paged Block Streamer (`crates/nexus-ir`)**: Uses `memmap2` to inspect `.gguf` (v2/v3) and `.safetensors` model headers without loading full weights into RAM, generating `.nexus-ir` manifests (layer/tensor offset maps, standardized Attention Topology $L, H_q, H_{kv}, d_{head}$, sparsity bitmasks, and paged concept blocks) and a CPU Lookahead Router ($L_0 - L_3$) targeting `2%–15%` active parameters per token.
   - **1.58-Bit Ternary Execution Kernels (`crates/nexus-ternary-kernels`)**: Packs ternary weights ($W \in \{-1, 0, +1\}$) into 2-bit physical storage (4 weights/byte), skips zero states, and executes matrix-vector products via integer addition/subtraction and Absmean scaling ($\alpha$) across CPU SIMD (AVX2/AVX-512/NEON) and `wgpu` compute shaders (with automatic CPU SIMD fallback when no GPU adapter is present).
   - **SVD Analysis & 1.58-Bit Ternary Post-Training Quantisation Pipeline (`research/weight-compiler`)**: Python SVD low-rank analysis (report-only — it changes no weight), Absmean 1.58-bit round-to-nearest ternary post-training quantization, layer-by-layer cosine similarity validation, and activation sparsity domain clustering across coding, math, tool-routing, and summarization prompts. No training, distillation, or calibration-data step exists here yet (label corrected per `UNX-DOC-12` / `UNX-GAP-21`; see also `research/weight-compiler/fidelity_and_bridge_harness.py`).
3. **Comparative Benchmark Suite (`benchmarks/baseline-runner`) & Living Security/Documentation Suite (`docs/`)**:
   - Evaluates Vanilla Ollama+MCP (20 full schemas in prompt) vs. NEXUS-CT Middleware vs. Track 2 Ternary Helper Runtime across prompt tokens/turn, schema token reduction (>=90%), TTFT, tokens/sec, RAM footprint, cache hit rate, redundant tool calls, and task completion accuracy.
   - Complies strictly with `CLAUDE.md` (NIST SP 800-218 SSDF, NIST SP 800-53 Rev. 5, DISA STIG, OWASP ASVS L2, CWE Top 25: parameterized SQL, SHA-256 hashing, allow-lists, file security headers, docstrings, `SECURITY:` inline comments, and full `docs/` tree).

---

## Feature Inventory

Every feature discovered during Step 0 Survey (`F-01` through `F-20`), the compiler/runtime and desktop features (`F-21` through `F-31`), and the universal `.nxm` plan features (`F-32` through `F-38`, registered for `UNX-DOC-04` on 2026-11-28 with milestone text that says real-run verification is PLANNED), is assigned to an implementation milestone below (none unassigned):

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F-01 | Cross-Platform Monorepo Layout (`nexus-engine`) & `.gitignore` | Unified Cargo workspace (`crates/*`), Node/TypeScript workspace (`packages/*`, `benchmarks/*`), Python `research/weight-compiler/`, `docs/` mirror, and `.gitignore` excluding `.agents/`, `target/`, `node_modules/`, `.venv/`, `*.db*`. | M1 | `00_NEXUS` §4–5, `01_NEXUS` §2, `02_NEXUS` Task 0.1 |
| F-02 | Comparative Baseline & NEXUS Benchmark Runner (`benchmarks/baseline-runner`) | Measures vanilla Ollama `/api/chat` with 20 MCP tool schemas across middleware and runtime benchmarks; M9 analytic device preflight (`evaluate_device_tune`) evaluates all 16 `(mode, tier)` candidates against host RAM/storage/CPU/GPU roofline bounds while live multi-round hardware trials remain open on dedicated hosts. | M4 / M9 (Analytic preflight implemented; live multi-host hardware sweeps open) | `02_NEXUS` Task 0.2 & Task 5.3, `PDF` pp. 17–20 |
| F-03 | Unified Transactional SQLite State DB (`crates/nexus-store`) | Embedded SQLite (`rusqlite` bundled + FTS5 + float32 vector cosine similarity) managing `artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, and `tool_cards` with parameterized queries (`CWE-89`). | M1 | `01_NEXUS` §1, §3.1–3.3, `02_NEXUS` Task 1.1 |
| F-04 | Ollama HTTP & SSE Reverse Proxy (`crates/nexus-proxy`) | Rust `axum` + `tokio` HTTP/SSE proxy (`127.0.0.1:11435` -> `127.0.0.1:11434`) exposing `26` routes across Ollama/OpenAI (`/api/chat`, `/api/generate`, `/v1/chat/completions`, `/api/embed`, `/api/tags`, `/v1/models`, `/api/show`, `/api/ps`, `/health`) + NEXUS Airlock/Tool/Packer/Memory/Failure/State/Config routes (`/nexus/packer/preview`, `/nexus/tools{,/route,/execute}`, `/nexus/artifacts`, `/nexus/airlock/{ingest,query}`, `/nexus/memories{,/delete}`, `/nexus/failures{,/clear}`, `/nexus/graph`, `/nexus/state/{summary,details,prune}`, `/nexus/config`, `/nexus/config/reset`) with `VisionSessionCache` deduplication, `x-nexus-*` telemetry headers, live tuning propagation through executor/workflows/airlock/chat, and `--mock-ollama` mode. | M2 | `00_NEXUS` §4, `01_NEXUS` §1–2, `02_NEXUS` Task 1.2 |
| F-05 | Data Airlock Tool Output Interceptor (`crates/nexus-airlock`) | Intercepts MCP tool outputs `> 250` tokens (passing `<= 250` tokens through), archives lossless raw payload in `artifacts`, and returns a `~30-token` structural Concept Map (`artifact_id`, JSON keys, line counts, section headers). | M1 | `00_NEXUS` §2–3, `01_NEXUS` §2, §3.1, `02_NEXUS` Task 1.3 |
| F-06 | Token-Budgeted Context Packer & KV-Prefix Stabilizer (`crates/nexus-packer`) | Maintains ~500-word active Working Memory budget and locks deterministic prefix order (`System Instructions -> Goal/Constraints -> Stable Task Graph Slice -> Episodic Concepts -> Top-k Tool Cards -> Working Memory`). | M1 | `00_NEXUS` §3, `01_NEXUS` §2, `02_NEXUS` Task 1.4 & 3.2 |
| F-07 | Built-In Virtual Tool: `capability.find` (`crates/nexus-packer` & `crates/nexus-proxy`) | Queries `tool_cards` hybrid index to dynamically discover and mount full JSON schemas (`full_schema_json`) when invoked or when `NEED_CAPABILITY: <tag>` is emitted. | M1 | `00_NEXUS` §3, `01_NEXUS` §4.1, `02_NEXUS` Task 2.3 |
| F-08 | Built-In Virtual Tool: `artifact.query` (`crates/nexus-airlock` & `crates/nexus-packer`) | Executes structural extraction (line slicing `lines:A-B`, JSONPath `$.key`, section headers, ReDoS-safe regex) against raw payloads in `artifacts` with provenance citations. | M1 | `01_NEXUS` §4.2, `02_NEXUS` Task 1.4 |
| F-09 | Built-In Virtual Tool: `memory.recall` (`crates/nexus-store` & `crates/nexus-packer`) | Searches `episodic_memories` via hybrid FTS5 BM25 + float32 vector cosine similarity rank fusion within `budget_tokens`. | M1 | `01_NEXUS` §4.3, `02_NEXUS` Task 1.4 |
| F-10 | Built-In Virtual Tool: `task.update` & Working Memory Scrubber (`crates/nexus-packer`) | Updates `task_nodes` status (`active`, `completed`, `pruned`, `failed`), scrubs intermediate Working Memory turns for completed subgoals, and collapses them into a single verified `Fact` node with `provenance_id`. | M1 | `01_NEXUS` §4.4, `02_NEXUS` Task 3.1 |
| F-11 | TypeScript MCP Host Pool & Tool Card Compiler (`packages/mcp-gateway`) | Connects to stdio/SSE MCP servers (`@modelcontextprotocol/sdk`), validates schemas (`zod`), enforces permissions/rate-limits/secret redaction, and compiles tools into compact `ToolCard` records in `nexus-store`. | M4 | `00_NEXUS` §3–4, `01_NEXUS` §3.3, `02_NEXUS` Task 2.1 |
| F-12 | Hybrid Tool Router (`crates/nexus-store` & `crates/nexus-proxy`) | Combines FTS5 BM25, vector cosine similarity, and `capability_tags` to inject only top `1–5` compact `ToolCard` summaries per turn (~90%+ schema token reduction), lazily expanding `full_schema_json` on selection. | M1 | `00_NEXUS` §2–3, `01_NEXUS` §3.3, `02_NEXUS` Task 2.2 |
| F-13 | Tool Call Cache, Deduplication & Failure Memory (`crates/nexus-proxy`) | Exact (`tool_name + SHA-256 args_hash + server_version`) and semantic cache strictly for `readonly` tools with TTL/ETag, idempotency keys for `write`/`destructive` tools, and Failure Memory blocking repeated broken calls. | M2 | `02_NEXUS` Task 2.3, `PDF` pp. 13, 15, 18–20 |
| F-14 | Task State Graph Edges, Verifier & Provenance Enforcement (`crates/nexus-proxy` & `crates/nexus-packer`) | Validates tool arguments against full MCP JSON schema, checks permissions/side-effects, links `contradicts`/`supersedes`/`supports`/`depends_on`/`derived_from`/`produced_by` edges, and rejects summarized facts lacking valid `source_artifact_id`/`provenance_id`. | M2 | `01_NEXUS` §3.2, `02_NEXUS` Task 3.1 & 3.3 |
| F-15 | Declarative Multi-Step Workflow Executor (`crates/nexus-proxy`) | Executes compact multi-step declarative tool workflows in a single turn, pausing immediately on errors, ambiguity, or `write`/`destructive` side-effect boundaries. | M2 | `PDF` p. 19 |
| F-16 | Developer CLI (`packages/nexus-cli`) | CLI (`status`, `tools register`, `tools route`, `graph inspect`, `airlock query`, `benchmark`) for inspecting SQLite state, managing MCP tool cards, querying artifacts, and running benchmarks. | M4 | `01_NEXUS` §2, `CLAUDE.md` §5 |
| F-17 | Track 2 Zero-Copy Universal IR Inspector & Paged Block Streamer (`crates/nexus-ir`) | Zero-copy `memmap2` parser for `.gguf` (v2/v3) and `.safetensors` headers producing `.nexus-ir` manifests (layer/tensor offsets, Attention Topology, sparsity masks, paged concept blocks) and CPU Lookahead Router ($L_0 - L_3$). | M3 | `01_NEXUS` §5.1, §5.3, `02_NEXUS` Task 4.1 & 5.2 |
| F-18 | Track 2 SVD Analysis & 1.58-Bit Ternary Post-Training Quantisation Pipeline (`research/weight-compiler`) | Python pipeline (`numpy`, `scipy`, `safetensors`) performing report-only SVD analysis, Absmean 1.58-bit round-to-nearest ternary quantization ($\alpha = \frac{1}{N}\sum |W_{ij}|$; post-training, no calibration data), layer-by-layer cosine similarity validation, and 3D Concept Graph sparsity clustering. Named "Distillation" before `UNX-DOC-12` corrected the label on 2026-11-26. | M3 | `01_NEXUS` §5.2–5.3, `02_NEXUS` Task 4.2 & 5.1 |
| F-19 | Track 2 Portable CPU SIMD & WGPU Ternary Kernels (`crates/nexus-ternary-kernels`) | 2-bit packed ternary (`-1, 0, +1`) zero-skipping integer addition/subtraction matrix kernels with CPU SIMD (AVX2/NEON) and `wgpu` compute pipeline (with automatic CPU fallback). | M3 | `01_NEXUS` §5.2, `02_NEXUS` Task 4.3 |
| F-20 | Mandatory Security Controls & Living `docs/` Suite (`CLAUDE.md` & `docs/`) | NIST/STIG/OWASP/CWE security headers, docstrings, `SECURITY:` comments, dependency CVE audit logs, and complete `docs/` tree (`README.md`, `CHANGELOG.md`, `SECURITY-LOG.md`, `specs/`, `features/`, `commands/`, `configuration/`, `files/`). | M1 | `CLAUDE.md` §1–8, `01_NEXUS` §2 |
| F-21 | Ollama Store Ingestion, Full GGUF (21 Quants), HuggingFace `.safetensors` & Architecture Classifier (`crates/nexus-ollama`, `crates/nexus-ir`) | Discovers `~/.ollama/models` (`manifests/` + `blobs/sha256-*` with `CWE-22` allow-list & SHA-256 verification), reads GGUF v2/v3 with 21 GGML block dequantizers + custom alignment, parses `.safetensors`/`config.json`/sharded indexes, and classifies Dense Transformer, Sparse MoE, and Mamba/SSM & Hybrid architectures. | M6 | `ORIGINAL_REQUEST` 2026-11-19 |
| F-22 | Unified `.nexus` v1 Binary Container Format, Grouped Ternary/SSM Kernels & Streaming Compiler (`crates/nexus-ollama`, `crates/nexus-ternary-kernels`, `docs/specs/nexus-format.md`) | Versioned `NEXUS\0\x01\0` 64B-aligned `memmap2` binary format unifying per-row/group-128 1.58-bit ternary weights, preserved `F16`/`Q8_0`/`Q4_0` sensitive layers, MoE routing & Mamba/SSM layer graphs, embedded tokenizer, hardware profiles, cosine-similarity/MSE report, AVX2/NEON SIMD + Mamba selective scan kernels, and deterministic synthetic model builders. | M6 | `ORIGINAL_REQUEST` 2026-11-19 |
| F-23 | Native `.nexus` Inference Runtime & OpenAI/Ollama HTTP/SSE Server (`crates/nexus-runtime`) | Zero-copy `memmap2` inference engine executing real forward passes & autoregressive generation (Dense Attention+RoPE+GQA+SwiGLU, Sparse Top-k MoE skipping inactive experts, Mamba/SSM $O(1)$ selective scan, Hybrid), Hardware-Adaptive `TierPlanner`, N9/M9 `/v1/nexus/tune-for-device`, `/v1/nexus/auto-configure`, `/v1/nexus/runtime/config{,/reset}`, tokenizer, sampler, CLI (`run`/`serve`/`bench`), and OpenAI/Ollama + `/nexus/models/*` API (`127.0.0.1:11436`), fully decoupled from Track 1 crates. | M6 | `ORIGINAL_REQUEST` 2026-11-19 |
| F-24 | Live Ollama Middleware Parity & Vision/Multimodal Efficiency (`crates/nexus-proxy`, `crates/nexus-airlock`, `crates/nexus-packer`) | Implemented and verified in mock/contract/E2E tests: genuine upstream forwarding for `/v1/chat/completions` & `/api/chat` (JSON + SSE/NDJSON), multimodal `ChatMessage`, Airlock image magic-byte & dimension extraction, telemetry headers, additional compatibility routes, and localhost CORS; external Ollama daemon runs on target GPU hosts remain hardware-dependent. | M7 (DONE — Fixture/E2E Verified) | `ORIGINAL_REQUEST` 2026-11-19 |
| F-25 | SQLite Read/Write Efficiency & MCP Gateway Bridge (`crates/nexus-store`, `crates/nexus-airlock`, `crates/nexus-proxy`, `packages/mcp-gateway`) | Implemented and verified: cached prepared queries/batch upserts, fast `artifact_exists` metadata checks, streamed artifact slicing, and authenticated loopback MCP HTTP bridge passing `96/96` Gateway (`15` Tier 5 suites) tests and `run_gateway_proxy_integration.mjs`. | M7 (DONE) | `ORIGINAL_REQUEST` 2026-11-19 |
| F-26 | Reproducible, Viewable Comparative Benchmarks (`benchmarks/baseline-runner`, `packages/nexus-cli`, `package.json`, `scripts/benchmark-http.py`) | Implemented and fixture-verified (`6/6` runner tests, `T3-20`, `T4-09`, HTTP catalog/deadline checks with JSON/MD/HTML reports); independent real-model comparisons on target GPU hardware and repeated hardware trials remain under `M9`. | M8 (Fixture-Verified; N9 hardware runs pending) | `ORIGINAL_REQUEST` 2026-11-19 |
| F-27 | NexusEngineLLM Desktop Application Foundation (`deprecated/nexus-desktop`, formerly `packages/nexus-desktop`; deprecated 2026-11-24) | Loopback Studio Web-UI server (`127.0.0.1:11438`) with CSRF same-origin guard, `//` SSRF collapse, strict CSP & SSRF-protected local API proxy, 8 interactive views (`Chat Studio + Vision + Pipeline Flow SVG + X-Ray`, `Model Library & Converter` w/ `.nxm`, `ternary-all` & `--verify-digest`, `MCP Toolkit + Airlock + Memories + Failures + Graph`, `Hardware & Benchmarks` w/ `4×4` Fit Matrix, N9/M9 `Tune for My Device` Feasibility Evaluator & Context Scaling SVG, `Fourth Mode & 5.00T Distributed Swarm` w/ Cognitive Git, `.nxdataset`, SLA Tuner, 500-node scale-up & Configurable Domain Safeguards Console, `Dual-Mode Wiki & Tutorials`, `Developer API Docs v2.5.0`, and `Settings & Control` w/ 6 themes, 5 accents, UI scale, full Dev Control Plane, Live Config Diff, Reset Defaults, Daemon Supervisor & WAL Pruner), persisted chats/tutorials, `Ctrl+K` Command Palette (`32/32` tests), and `src-tauri/` (`--features native-webview` optional; `2/2` headless tests). | M8 (Core UI & Tests DONE; Tauri native GUI packaging pending) | `ORIGINAL_REQUEST` 2026-11-19 |
| F-28 | In-Depth Roadmap Status, Local PC Runbook & Living Docs Sync (`docs/ROADMAP_STATUS.md`, `docs/`) | `docs/ROADMAP_STATUS.md`, `docs/RELEASE-VALIDATION.md`, `docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`, and `docs/track2/desktop-studio-nextgen-capabilities-brainstorm.md` record verified builds, 234 E2E results, and open hardware/packaging items. | M8 (DONE) | `ORIGINAL_REQUEST` 2026-11-19 |
| F-29 | Electron Desktop Command Center (`deprecated/desktop-electron`, formerly `desktop/electron`; deprecated 2026-11-24) | Sandboxed Electron control surface (`index.html` + synced `preview.html`) for the proxy with Overview, multi-turn Chat + Quick 4-Mode × Low–Ultra Auto-Run Strip + `#generateBtn`, graph `unlinkNode`/reset, `.nxm`/`nexus-gguf` catalog filter, strictly offline Dual-Mode `Wiki & API Docs` tab (`tabDocs` / `viewDocs`), Settings w/ 5 themes, Universal Auto-Configurator, full live `/nexus/config` + `/nexus/config/reset` controls, Fourth Mode $M \times \#B$ Fit Calculator, Safe Diagnostic Summary Copy, `Ctrl+K` tab cycler, allow-listed IPC (`invokeWithHeaders` + `configReset`), secret-scrubbed supervisor, and `deprecated/desktop-rust` (formerly `desktop/rust`) pure-Rust modules (`12/12` headless Cargo tests + Quick Strip React UI esbuild verified); **81** headless Node tests. | M8 (Electron & pure-Rust core complete; packaged installers & WebKitGTK launch pending) | `01_NEXUS` §1 |
| F-30 | Local Model Discovery & Source Catalog (`deprecated/desktop-electron/src/lib/model-registry.js`, `catalog.js`) | Bounded, read-only scans of local Ollama/Hugging Face/LM Studio/NEXUS roots, format classification, allow-listed catalog search and explicit pull/inspect/convert/register/serve planning. Conversion support/status remains format-specific and is not implied by discovery. | M8 | `ORIGINAL_REQUEST` 2026-11-19 |
| F-31 | Swarm Topology Editor (`deprecated/desktop-electron/src/lib/graph.js`, `graph-session.js`) | Editable source/router/MoE/cluster/convert/runtime/sink graph with validation, cycle rejection and persistence; currently a configuration editor/spec alongside `nexus-runtime`'s distributed swarm coordinator (`crates/nexus-runtime/src/fourth_mode.rs`). | M8 | `ORIGINAL_REQUEST` 2026-11-19 |
| F-32 | Unified `.nxm` Format Readers & Format Registry (`crates/nexus-ollama`, `crates/nexus-ir`, `registry/`) | Format readers and the format registry of the universal `.nxm` plan (`UNX-FMT`, `UNX-TAX` registries): safetensors, GGUF, Ollama store, folder and archive readers, with unknown formats reported as unknown. Code is merged; no real-model run has verified it yet (`docs/qa/real-run-test-plan.md` section 5.2). | UNX-P0..P9 (code merged; real-run verification PLANNED) | `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` §3 (F-32) |
| F-33 | Automatic Model Detection & Capability Tagging (`crates/nexus-detect`, `/v1/nexus/tags` routes) | Recognition rules, tag records (`docs/specs/unx-tag-record.md`), folder scans and the tag routes of the universal `.nxm` plan (`UNX-DET`, `UNX-TAX`). Code is merged; accuracy on real model folders is not yet measured (`UNX-QA-02`). | UNX-P0..P9 (code merged; real-run verification PLANNED) | `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` §3 (F-33) |
| F-34 | Composite `.nxm` v2.1 Container & Unified Loader (`crates/nexus-runtime`, `crates/nexus-store`) | Composite container with a directory superblock, per-component integrity, mask handling and selective loading (`UNX-CON`, `UNX-CMP`). Code is merged; round trips with real checkpoints are not yet executed. | UNX-P0..P9 (code merged; real-run verification PLANNED) | `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` §3 (F-34) |
| F-35 | Isolated Helper Backends, Sandboxed Conversion & Hub Lookup (`crates/nexus-runtime`) | Backend protocol, Linux seccomp and namespace isolation, sandboxed conversion of untrusted files, supervisor and opt-in Hub lookup (`UNX-RUN`, `UNX-SEC`). Linux paths ran in the 2026-11-28 workspace suite; Windows and macOS layers and escape tests are not yet executed. | UNX-P0..P9 (code merged; real-run verification PLANNED) | `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` §3 (F-35) |
| F-36 | Model Production, Dataset Ledger & Consent Records (`crates/nexus-runtime`) | `.nxdataset`, production records, speaker and face consent, modification records and EU record export (`UNX-RSH`, `UNX-SR-20`..`UNX-SR-25`). Code is merged; production with real small models is not yet run. | UNX-P0..P9 (code merged; real-run verification PLANNED) | `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` §3 (F-36) |
| F-37 | Merge, Fuse & Quantize Conversion Tooling (`crates/nexus-runtime`, `research/`) | Merge backend, quantisation conversion, fidelity gate and lineage (`UNX-CMP`, `UNX-QA-05`, `UNX-QA-11`). Code is merged; merged output has not yet been loaded and run from real checkpoints. | UNX-P0..P9 (code merged; real-run verification PLANNED) | `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` §3 (F-37) |
| F-38 | UNX Desktop Hand-over Surfaces (`claude-ui`, `claude-rust`) | The desktop requirements (`DR-*`) and tasks (`UNX-DSK`) of the universal `.nxm` plan: detection, tags, composite container and production in the NEXUS Desktop views. Real-window runs are not yet executed. | UNX-P0..P9 (code merged; real-run verification PLANNED) | `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` §3 (F-38) |

---

## Milestones

| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| 1 | **M1: Monorepo Foundation, Track 1 Storage (`nexus-store`), Data Airlock (`nexus-airlock`) & Context Packer (`nexus-packer`)** | Create `.gitignore`, root `Cargo.toml` workspace (all 6 member crates initialized so workspace builds cleanly), root `package.json` + `tsconfig.json`, initial `docs/` suite (`README.md`, `CHANGELOG.md`, `SECURITY-LOG.md`, `specs/`), and full production implementations + unit/security tests of `crates/nexus-store`, `crates/nexus-airlock`, and `crates/nexus-packer` (`F-01`, `F-03`, `F-05`, `F-06`, `F-07`, `F-08`, `F-09`, `F-10`, `F-12`, `F-20`). Commit & push to `origin/main`. | none | DONE |
| 2 | **M2: Track 1 HTTP/SSE Proxy, Lazy Schema Expansion, Caching, Failure Memory, Verifier & Workflow Executor (`nexus-proxy`)** | Implement `crates/nexus-proxy` (`F-04`, `F-13`, `F-14`, `F-15`) including `axum` HTTP/SSE proxy (`11435 -> 11434`), `/api/chat`, `/v1/chat/completions`, `/api/embed`, `/api/tags`, `/health`, `/nexus/airlock/ingest`, `/nexus/tools/execute`, `/nexus/state/summary`, `--mock-ollama` mode, lazy schema expansion, `readonly` exact/semantic cache, Failure Memory, Verifier schema/provenance checks, and declarative workflow execution. Commit & push to `origin/main`. | M1 | DONE |
| 3 | **M3: Track 2 Zero-Copy Universal IR (`nexus-ir`), Ternary Execution Kernels (`nexus-ternary-kernels`) & Python Weight Compiler (`research/weight-compiler`)** | Implement `crates/nexus-ir` (`F-17`), `crates/nexus-ternary-kernels` (`F-19`), and `research/weight-compiler` (`F-18`) covering zero-copy `memmap2` `.gguf`/`.safetensors` inspection, `.nexus-ir` manifest generation, CPU Lookahead Router ($L_0 - L_3$), 2-bit packed ternary Absmean quantization, CPU AVX2/SIMD + `wgpu` zero-skipping addition/subtraction kernels, and Python SVD analysis + Absmean ternary post-training quantisation + cosine similarity & sparsity clustering scripts (no training or distillation; label corrected per `UNX-DOC-12`). Commit & push to `origin/main`. | M1 | DONE |
| 4 | **M4: Track 1 TypeScript MCP Gateway (`mcp-gateway`), Developer CLI (`nexus-cli`), Comparative Benchmark Runner (`baseline-runner`) & Full `docs/` Sync** | Implement `packages/mcp-gateway` (`F-11`), `packages/nexus-cli` (`F-16`), `benchmarks/baseline-runner` (`F-02`), and complete all `docs/features/`, `docs/commands/`, `docs/configuration/`, `docs/files/`, `docs/CHANGELOG.md`, and `docs/SECURITY-LOG.md` (`F-20`). Commit & push to `origin/main`. | M1, M2, M3 | DONE |
| 5 | **M5: Baseline E2E Suite Pass (Tiers 1–4 — 234 Opaque-Box Tests)** | Validate and pass 100% of E2E tests sequentially across Tiers 1–4 (`234/234` passed + Tier 5 `mcp_gateway_http` `96/96` + `rust_proxy_policy` `1/1` + `run_gateway_proxy_integration.mjs`) and maintain 100% E2E regression green across all continuation milestones. | M1, M2, M3, M4, `TEST_READY.md` | DONE (Regression-Gated; Docker/cargo-audit open at release tag) |
| 6 | **M6: Track 2 Unified Model Compiler (`nexus-ollama`), `.nexus` v1 / `.nxm` v2 Format, Enhanced Kernels/IR (`nexus-ternary-kernels`, `nexus-ir`), Native Runtime (`nexus-runtime`) & Fourth Mode (`5.00T` Swarm + Configurable Safeguards)** | Implemented & Cargo/E2E verified: `F-21`, `F-22`, `F-23`, `SafeTensors-NX` `.nxm` v2, Elastic `M x #B` Slicer, Scale-Agnostic Cycler (`3B`–`5.00T+`), Live Growth past `600B`, Distributed `5.00T` Swarm, Configurable Domain Safeguards (`12` user-toggleable contexts + Authorized Pentest Lab preset + `1` immutable core, `/v1/nexus/safeguards*`), and `verify-fourth-mode-checklist.py` (`16860/16860`); real-checkpoint hardware sweeps remain under `M9`. | M3 | DONE (Code & Fixture Verified) |
| 7 | **M7: Track 1 Live Ollama Middleware Parity, Vision/Multimodal Deduplication, R/W Efficiency & MCP Gateway Bridge** | Implemented & verified: `F-24`, `F-25` live forwarding, multimodal `ChatMessage`, Airlock image magic-byte & dim headers, batch SQLite upserts/`artifact_exists`, and loopback MCP bridge. | M1, M2, M4, M6 | DONE |
| 8 | **M8: NEXUS Desktop (`claude-ui` + `claude-rust`), Comparative Benchmarks (`baseline-runner`), Roadmap Status (`docs/ROADMAP_STATUS.md`) & Public Site (`site/`)** | Reconciled 2026-12-02: the three legacy desktop apps (`deprecated/nexus-desktop`, `deprecated/desktop-electron`, `deprecated/desktop-rust`) were deprecated on 2026-11-24 and their unshipped packaging items (Electron/WebKitGTK/`desktop-rust` Vite installers) are **checked off as superseded / no longer aligned with project scope**. Active replacement **NEXUS Desktop (`claude-ui/` + `claude-rust/`)** has full legacy UI parity (`UIP-01`–`UIP-13` `13/13`, `claude-ui` `165/165` unit tests, `claude-rust` `172/172` Cargo tests + release build `EXIT 0`, and `MPX-5` click-through `HistoryTest/runs/2026-12-02_071625Z_claude-ui-mpx-click_7e32dab/RUN.md`), alongside `baseline-runner`, `docs/ROADMAP_STATUS.md`, and the public Vercel site (`site/`). | M6, M7 | DONE (Active Desktop Verified; Legacy Deprecated-App Packaging Superseded) |
| 9 | **M9: Adaptive device benchmarking & user-targeted configuration** | Reconciled 2026-12-02: analytic roofline estimator + honest `NOT_FEASIBLE_ON_THIS_PROFILE` gate shipped on `/v1/nexus/tune-for-device` (`evaluate_device_tune`), AND real-model multi-host benchmarks are recorded & archived in `HistoryTest/`: W4 native CPU + HTTP + conformance (`2026-11-28_134857Z_w4-benchmarks_3534a17`), size-ladder dynamic slicing up to 14.77B (`2026-11-29_060000Z_ollama_df7b3cf`), W8 671B DeepSeek-V3 native sliced run (`docs/qa/real-run/w8-600b.md`), `RCR-14` multi-machine Cloud + Ryzen 9 5900X concurrent serving & MoE slice benchmarks (`docs/reports/20261201-rubiks-cube-benchmarks.md`, `2026-12-01_160040Z_runtime-cube_2d137b9`), and `NNS-9` 2-bit elastic precision real runs (`2026-12-02_063600Z_runtime-nns-elastic-real_6895482`). Legacy Studio-tab auto-sweep items are superseded by the active `RCR`/`NNS`/`NRT`/`NFL` plans; additional GPU/host sweeps continue under those plans. | M5, M6, M8, runnable inference backend | DONE (Preflight & Multi-Host Real Benchmarks Archived; Ongoing Calibration Under RCR/NNS/NRT) |
| 10 | **M10: Persistent large-model feasibility research loop (north star)** | Reconciled 2026-12-02: Cycle 1 Living Feasibility Notebook operationalized ([`docs/research/n10-feasibility-notebook.md`](docs/research/n10-feasibility-notebook.md)) alongside measured `UNX-RSH-01`..`09` low-bit/DiT/ASR/FFN-tiling/QAT/outside-engine go/no-go studies ([`docs/research/go-no-go-by-component-kind.md`](docs/research/go-no-go-by-component-kind.md)), W8 671B native sliced inference, and active modular frontier plans (`RCR`, `NNS`, `OGEC`, `MPI`, `MPX`, `SWM`, `NT`, `SWP`, `UNX`). Legacy umbrella milestone setup is complete; recurring Cycle 2+ empirical updates continue as standing research under the modular plans. | Ongoing | DONE (Operationalized; Recurring Research Tracked Under Modular Feature Plans) |

---

## Interface Contracts

### 1. `crates/nexus-store` ↔ `nexus-airlock`, `nexus-packer`, `nexus-proxy`, `mcp-gateway`
- **Database File**: SQLite database at path configured by `NEXUS_DB_PATH` (default `./nexus_state.db`) with `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`.
- **Tables**:
  1. `artifacts (id TEXT PRIMARY KEY, tool_name TEXT NOT NULL, args_hash TEXT NOT NULL, raw_payload BLOB NOT NULL, byte_size INTEGER NOT NULL, structure_map TEXT NOT NULL, created_at INTEGER NOT NULL, ttl INTEGER)`
  2. `episodic_memories (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, entry_type TEXT NOT NULL CHECK(entry_type IN ('fact','observation','summary','decision','artifact')), content TEXT NOT NULL, source_artifact_id TEXT REFERENCES artifacts(id), confidence REAL NOT NULL CHECK(confidence >= 0.0 AND confidence <= 1.0), embedding BLOB, created_at INTEGER NOT NULL)` + FTS5 virtual table `episodic_memories_fts(id UNINDEXED, session_id UNINDEXED, content)`
  3. `task_nodes (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, node_type TEXT NOT NULL CHECK(node_type IN ('Goal','Subgoal','Constraint','Fact','Artifact','ToolCall','Observation','Decision','Error')), status TEXT NOT NULL CHECK(status IN ('active','completed','pruned','failed')), summary TEXT NOT NULL, provenance_id TEXT)`
  4. `task_edges (source_id TEXT NOT NULL REFERENCES task_nodes(id), target_id TEXT NOT NULL REFERENCES task_nodes(id), relation TEXT NOT NULL CHECK(relation IN ('depends_on','derived_from','produced_by','contradicts','supports','supersedes')), PRIMARY KEY (source_id, target_id, relation))`
  5. `tool_cards (id TEXT PRIMARY KEY, server_name TEXT NOT NULL, tool_name TEXT NOT NULL, capability_tags TEXT NOT NULL, one_line_purpose TEXT NOT NULL, compact_signature TEXT NOT NULL, full_schema_json TEXT NOT NULL, side_effect_level TEXT NOT NULL CHECK(side_effect_level IN ('readonly','write','destructive')), embedding BLOB)` + FTS5 virtual table `tool_cards_fts(id UNINDEXED, tool_name, capability_tags, one_line_purpose)`
- **Rust API (`nexus_store::NexusStore`)**:
  - `NexusStore::open(path: impl AsRef<Path>) -> Result<Self, StoreError>`
  - `NexusStore::open_in_memory() -> Result<Self, StoreError>`
  - `insert_artifact(&self, artifact: &Artifact) -> Result<(), StoreError>`
  - `get_artifact(&self, id: &str, now_ms: i64) -> Result<Option<Artifact>, StoreError>` (enforces `ttl` expiration check)
  - `insert_memory(&self, mem: &EpisodicMemory) -> Result<(), StoreError>`
  - `recall_memories(&self, session_id: Option<&str>, query: &str, query_embedding: Option<&[f32]>, budget_tokens: usize) -> Result<Vec<ScoredMemory>, StoreError>` (hybrid FTS5 BM25 + cosine similarity rank fusion within token budget)
  - `upsert_task_node(&self, node: &TaskNode) -> Result<(), StoreError>`
  - `insert_task_edge(&self, edge: &TaskEdge) -> Result<(), StoreError>`
  - `get_session_task_graph(&self, session_id: &str) -> Result<(Vec<TaskNode>, Vec<TaskEdge>), StoreError>`
  - `upsert_tool_card(&self, card: &ToolCard) -> Result<(), StoreError>`
  - `route_tools(&self, query: &str, query_embedding: Option<&[f32]>, top_k: usize) -> Result<Vec<ScoredToolCard>, StoreError>`
  - `compute_deterministic_embedding(text: &str, dims: usize) -> Vec<f32>` (normalized L2 float32 embedding for offline/deterministic fallback when Ollama `/api/embed` is unavailable)

### 2. `crates/nexus-airlock` ↔ `nexus-store` & `nexus-packer`
- **Threshold**: Default `250` estimated tokens (`estimate_tokens(text: &str) -> usize`).
- **Interception Contract (`Airlock::intercept`)**:
  - Input: `tool_name: &str`, `normalized_args_json: &str`, `raw_payload: &[u8]`, `ttl: Option<i64>`, `store: &NexusStore`.
  - If token count `<= threshold` (e.g., `250`): returns `AirlockOutcome::PassThrough { text, token_count }`.
  - If token count `> threshold`: computes SHA-256 `args_hash` and deterministic SHA-256 `artifact_id`, extracts structural outline (`structure_map` JSON with `kind`, `line_count`, `byte_size`, `json_keys`, `headers`), persists `Artifact` in `NexusStore`, and returns `AirlockOutcome::Intercepted { artifact_id, concept_map, structure_map, byte_size, original_tokens, compressed_tokens }` where `concept_map` is `~30 tokens` (`[AIRLOCK artifact_id=<id> bytes=<B> lines=<L> keys=<K> sections=<S>] Use artifact.query(artifact_id, query) to inspect slices.`).
- **Query Contract (`Airlock::query_artifact`)**:
  - Supports `lines:<start>-<end>` (1-indexed inclusive), `jsonpath:<$.path.to.field>` (or `$.path` directly), `section:<header_substring>`, and `regex:<pattern>` (bounded via Rust `regex` crate).
  - Returns `ArtifactQueryResult { artifact_id, query, matched_content, provenance: String }` or `AirlockError` (`NotFound`, `Expired`, `InvalidQuery`).

### 3. `crates/nexus-packer` ↔ `nexus-store`, `nexus-airlock`, `nexus-proxy`
- **Prefix Stability Contract (`ContextPacker::pack_prompt`)**:
  - Assembles prompt sections in strict deterministic order:
    1. `[SYSTEM_INSTRUCTIONS]`
    2. `[GOAL_AND_CONSTRAINTS]`
    3. `[STABLE_TASK_GRAPH_SLICE]` (verified `Goal`, `Constraint`, completed `Fact` nodes, active `Subgoal`s)
    4. `[EPISODIC_CONCEPTS]` (top recalled memories within budget)
    5. `[AVAILABLE_TOOL_ENGRAMS]` (4 built-in virtual tools + top-k compact `ToolCard` summaries; 0 raw external MCP schemas unless explicitly mounted)
    6. `[DYNAMIC_WORKING_MEMORY]` (bounded to `~500 words` / configured token budget; preserves exact variable names, numbers, file paths, code blocks, and latest errors)
  - Exposes `prefix_hash: String` (SHA-256 of sections 1–3) so KV-cache prefix stability across turns can be verified deterministically.
- **Working Memory Scrubber (`ContextPacker::scrub_subgoal`)**:
  - Triggered by `task.update(subgoal_id, "completed", distilled_summary, provenance_id)`.
  - Requires a non-empty `provenance_id` (`source_artifact_id` or existing node/memory ID) when recording verified facts; collapses intermediate `ToolCall`/`Observation` nodes/turns for `subgoal_id` into a single verified `Fact` node in `task_nodes` (`derived_from` edge to `subgoal_id`) and removes raw intermediate turns from the active Working Memory buffer.
- **Built-In Virtual Tools Dispatcher (`ContextPacker::execute_virtual_tool`)**:
  - `capability.find({ "description": "..." })` -> returns matching `ToolCard`s with `full_schema_json` mounted.
  - `artifact.query({ "artifact_id": "...", "query": "..." })` -> delegates to `Airlock::query_artifact`.
  - `memory.recall({ "query": "...", "budget_tokens": 256 })` -> delegates to `NexusStore::recall_memories`.
  - `task.update({ "subgoal_id": "...", "status": "completed|active|pruned|failed", "distilled_summary": "...", "provenance_id": "..." })` -> updates Task Graph and triggers Scrubber when `status == "completed"`.

### 4. `crates/nexus-proxy` HTTP/SSE & CLI Contract
- **Binary**: `nexus-proxy`
  - CLI Flags: `--host <ip>` (default `127.0.0.1`), `--port <u16>` (default `11435`), `--ollama-url <url>` (default `http://127.0.0.1:11434`), `--db-path <path>` (default `./nexus_state.db`), `--token-budget <usize>` (default `2048`), `--airlock-threshold <usize>` (default `250`), `--top-k-tools <usize>` (default `5`), `--mock-ollama` (enables built-in deterministic mock Ollama upstream).
- **HTTP Endpoints**:
  - `GET /health` -> `200 OK` `{"status":"ok","service":"nexus-proxy"}`
  - `POST /api/chat` -> Accepts Ollama chat payload (`model`, `messages`, `stream`, `tools`). Packs prompt via `nexus-packer`, routes top-k tools via `nexus-store`, forwards to upstream Ollama (or `--mock-ollama`), intercepts large tool outputs via `nexus-airlock`, and returns JSON (`stream: false`) or NDJSON/SSE stream (`stream: true`).
  - `POST /v1/chat/completions` -> OpenAI-compatible chat completions (`stream: false` JSON and `stream: true` SSE).
  - `POST /api/embed` -> Proxies to Ollama `/api/embed` or returns deterministic local float32 embedding vector `{"Embeddings": [[...]]}`.
  - `GET /api/tags` -> Returns available models JSON.
  - `POST /nexus/airlock/ingest` -> Direct Airlock ingestion endpoint for tool outputs.
  - `POST /nexus/tools/execute` -> Executes a tool call through **Verifier -> Failure Memory -> Readonly Cache -> Executor -> Airlock**, returning:
    `{ "tool_call_id": "...", "success": true|false, "summary": "...", "extracted_facts": [...], "error": null|"...", "raw_artifact_id": null|"...", "next_capabilities": [...], "cache_hit": true|false }`
  - `POST /nexus/workflows/execute` -> Executes a declarative multi-step workflow (`steps: [{ tool_name, args, side_effect_level }]`), pausing immediately on `write`/`destructive` side effects requiring approval, schema errors, or ambiguity.
  - `GET /nexus/state/summary` -> Returns counts of `artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, and `tool_cards`.

### 5. Track 2 Contracts (`crates/nexus-ir`, `crates/nexus-ternary-kernels`, `research/weight-compiler`)
- **`nexus-ir` CLI & Library**:
  - Zero-copy `memmap2` parser supporting `.gguf` (magic `GGUF`, v2/v3) and `.safetensors` (8-byte little-endian header length + JSON header).
  - Rejects truncated, out-of-bounds, or invalid header files safely without panicking.
  - Outputs `.nexus-ir` JSON manifest containing `source_format`, `file_size_bytes`, `attention_topology` (`num_layers`, `num_q_heads`, `num_kv_heads`, `head_dim`, `kv_bytes_per_token`), `tensors` (`name`, `shape`, `dtype`, `strides`, `byte_offset`, `byte_length`), `sparsity_masks`, and `paged_blocks`.
  - CLI: `nexus-ir inspect <path> [--output <out.json>]` and `nexus-ir route <manifest.json> --domain <coding|math|tool_routing|summarization>`.
- **`nexus-ternary-kernels` CLI & Library**:
  - Absmean quantization: $\alpha = \frac{1}{N}\sum |W_{ij}|$ (with $\alpha = 0$ safe handling), $\tilde{W}_{ij} = \text{Clip}(\text{Round}(W_{ij}/\alpha), -1, +1) \in \{-1, 0, +1\}$.
  - 2-bit physical bit-packing: 4 ternary weights per byte (`0b00 = 0`, `0b01 = +1`, `0b10 = -1`).
  - Zero-skipping integer addition/subtraction matrix-vector multiplication with final scaling by $\alpha$, implemented across scalar CPU, x86_64 AVX2/SIMD (and ARM NEON), and `wgpu` compute pipeline (gracefully falling back to CPU SIMD when no hardware/software GPU adapter is present).
  - CLI: `nexus-ternary quantize --rows <R> --cols <C> --input <json> [--output <file>]` and `nexus-ternary matmul --rows <R> --cols <C> --weights <json_or_bin> --input <json> [--backend auto|cpu|simd|wgpu]`.
- **`research/weight-compiler/compile_weights.py`**:
  - CLI: `python3 research/weight-compiler/compile_weights.py --input <safetensors_or_json> --output <out_dir> [--calibrate] [--profile-sparsity]`
  - Performs SVD analysis, Absmean 1.58-bit ternary quantization, layer-by-layer cosine similarity validation (reporting per-layer cosine similarity and mean squared error), and 3D Concept Graph domain block clustering.

### 6. TypeScript Packages (`packages/mcp-gateway`, `packages/nexus-cli`, `benchmarks/baseline-runner`)
- **`packages/mcp-gateway`**:
  - Compiles MCP tool definitions into `ToolCard` rows (`id = "<server>:<tool>"`, `one_line_purpose` <= 15 words, `compact_signature`, `full_schema_json`, `side_effect_level` in `readonly|write|destructive`, `capability_tags`, deterministic float32 `embedding`), validates tool arguments via `zod`/JSON Schema, redacts secrets (`API_KEY`, `TOKEN`, `PASSWORD`, `SECRET`, Bearer tokens), enforces server allow-lists and rate limits, and writes directly to SQLite (`nexus_state.db`).
- **`packages/nexus-cli`**:
  - CLI `node packages/nexus-cli/dist/index.js <command>`:
    - `status [--db <path>]`
    - `tools register --file <tools.json> [--db <path>]`
    - `tools route --query <text> [--top-k <n>] [--db <path>]`
    - `tools catalog [--runtime <npx|uvx|uv|npm|python|node|docker|go|rust|binary|all>] [--json]`
    - `tools add --from-public <id> | (--id <slug> --runtime <rt> --command <cmd> [--args <a,b>]) [--register-sqlite] [--db <path>]`
    - `registry generate [--check]`
    - `graph inspect [--session <id>] [--db <path>]`
    - `airlock query --artifact-id <id> --query <q> [--db <path>]`
    - `benchmark [--mode mock|live] [--output <report.json>]`
- **`benchmarks/baseline-runner`**:
  - CLI `node benchmarks/baseline-runner/dist/index.js [--mode mock|live] [--output <report.json>]`
  - Runs 20 realistic MCP tool schemas across multi-step agent tasks comparing Vanilla Baseline vs. NEXUS-CT Middleware vs. Track 2 Ternary Runtime, verifying `>= 90%` tool schema token reduction, `> 85%` airlock payload token reduction on large outputs, positive cache hit rate on repeated readonly calls, and loop prevention on failing calls.

---

## Code Layout

The default desktop app is NEXUS Desktop: the React interface in `claude-ui/` and the Tauri 2 app in `claude-rust/` (see [`docs/features/claude-desktop.md`](docs/features/claude-desktop.md)). The older desktop apps (NEXUS Studio, the Electron Command Center and its Tauri port) moved to `deprecated/` on 2026-11-24. They still build and are tested in CI, but they get no new features and are not shipped. See [`deprecated/README.md`](deprecated/README.md) for the old path to new path table.

```text
<repo-root>/
├── .gitignore                        # [M1] Excludes .agents/, target/, node_modules/, dist/, .venv/, *.db*, .env*
├── Cargo.toml                        # [M1] Rust Cargo Workspace manifest
├── Cargo.lock                        # [M1] Pinned Rust dependency lockfile
├── package.json                      # [M1] Node/TS Workspace manifest
├── package-lock.json                 # [M1/M4] Pinned Node dependency lockfile
├── tsconfig.json                     # [M1] Shared TypeScript configuration
├── PROJECT.md                        # [Orchestrator] Single source of truth project plan
├── TEST_INFRA.md                     # [E2E Track] E2E test infrastructure specification
├── TEST_READY.md                     # [E2E Track] E2E test suite completion signal
├── registry/                         # [M8] GitHub-attached public Multi-Runtime MCP Toolkits & Community Quorums manifests
├── scripts/                          # [M1–M8] Dev setup, release validation & generate-registry.mjs
├── crates/
│   ├── nexus-store/                  # [M1/M7] SQLite state DB, FTS5, vector search, ToolCard router, batch R/W
│   ├── nexus-airlock/                # [M1/M7] >250 token interceptor, Concept Map, vision magic-byte dedup, streaming query
│   ├── nexus-packer/                 # [M1/M7] Token budgeter, KV-prefix stabilizer, Scrubber, 4 virtual tools
│   ├── nexus-proxy/                  # [M2/M7] Axum HTTP/SSE proxy (11435->11434/11436), Vision, Cache, Verifier, MCP bridge
│   ├── nexus-ir/                     # [M3/M6] Zero-copy memmap2 GGUF(31 quants)/safetensors parser, .nexus-ir & Lookahead Router
│   ├── nexus-ternary-kernels/        # [M3/M6] 1.58-bit ternary (grouped, AVX2/NEON SIMD, WGPU), Transformer/MoE/Mamba-SSM ops
│   ├── nexus-ollama/                 # [M6] Ollama store/GGUF/safetensors/Mamba ingestion + .nexus v1 binary compiler & synth fixtures
│   └── nexus-runtime/                # [M6/M8] Zero-copy .nexus inference engine, Custom Quorums (/v1/nexus/quorums*) & OpenAI/Ollama HTTP/SSE API (:11436)
├── packages/
│   ├── mcp-gateway/                  # [M4/M7] TypeScript MCP host manager, Zod validator, batch upserts & loopback HTTP bridge
│   └── nexus-cli/                    # [M4/M8] Developer CLI for proxy, multi-runtime MCP toolkits, public registry, task graph, airlock & benchmarks
├── claude-ui/                        # [Desktop] NEXUS Desktop React interface (default desktop app)
├── claude-rust/                      # [Desktop] NEXUS Desktop Tauri 2 app, installers and signing (default desktop app)
├── deprecated/                       # Old desktop apps, moved here 2026-11-24; still tested in CI, not shipped (see deprecated/README.md)
│   ├── desktop-electron/             # [M8] Electron Command Center (F-29 to F-31), formerly desktop/electron
│   ├── desktop-rust/                 # [M8] Headless-tested Tauri 2 port of that shell, formerly desktop/rust
│   ├── desktop-shells-README.md      # Overview of the two shells above, formerly desktop/README.md
│   └── nexus-desktop/                # [M8] NEXUS Studio Web-UI server (:11438) + Tauri v2 scaffold (F-27), formerly packages/nexus-desktop
├── benchmarks/
│   └── baseline-runner/              # [M4/M8] Mock+Live Vanilla Ollama vs. NEXUS Middleware vs. Track 2 benchmark (JSON/MD/HTML)
├── research/
│   └── weight-compiler/              # [M3] Python SVD analysis, Absmean 1.58-bit ternary post-training quantisation & sparsity profiler
├── docs/                             # [M1–M8] Mandatory CLAUDE.md documentation suite, ROADMAP_STATUS.md & specs
│   ├── README.md
│   ├── ROADMAP_STATUS.md
│   ├── CHANGELOG.md
│   ├── SECURITY-LOG.md
│   ├── specs/                        # Includes nexus-format.md
│   ├── features/
│   ├── commands/
│   ├── configuration/
│   └── files/
└── tests/
    └── e2e/                          # [E2E Track] Opaque-box E2E test runner and Tier 1–4 test suites (234 tests)
```
