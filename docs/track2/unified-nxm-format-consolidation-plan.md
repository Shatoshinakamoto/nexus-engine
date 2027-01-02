# Unified `.nxm` / `.nexus` Model Format Consolidation, Debugging & Verification Plan

**Status:** Active Engineering Spec & Roadmap (`nexus-engine` v2.9+)  
**Related Code:** [nexus_format.rs](file:///home/antigravity/Shatoshinakamoto/nexus-engine/crates/nexus-ollama/src/nexus_format.rs), [safetensors_nx.rs](file:///home/antigravity/Shatoshinakamoto/nexus-engine/crates/nexus-ollama/src/safetensors_nx.rs), [compiler.rs](file:///home/antigravity/Shatoshinakamoto/nexus-engine/crates/nexus-ollama/src/compiler.rs), [fourth_mode.rs](file:///home/antigravity/Shatoshinakamoto/nexus-engine/crates/nexus-runtime/src/fourth_mode.rs), [server.rs](file:///home/antigravity/Shatoshinakamoto/nexus-engine/crates/nexus-runtime/src/server.rs)

---

## 1. Core Architectural Direction

Historically, NEXUS evolved two parallel representations:
1. **`.nexus` v1** (`NEXUS\x00\x01\x00` 64-byte header + SHA-256 JSON manifest + 64-byte aligned tensor payload in `nexus_format.rs`) supporting Dense Transformer, Sparse MoE, Mamba/SSM, and Hybrid architectures across `ternary-hybrid`, `ternary-all`, `q8_0`, `q4_0`, and `f16` policies.
2. **Fourth Mode `.nxm` v2 + `SafeTensors-NX`** (`NXM\x00\x02\x00\x00\x00` 8-segment 4096-byte page-aligned container in `safetensors_nx.rs`) introducing `CellMajorMicroCell`, polyglot `SafeTensors-NX` headers, append-only `CellAllocationTable` (CAT) self-growth, Neural RAID XOR parity recovery, `ZbsSparseTernaryBlock`, FWHT rotation, and `M × #B` Shared-Trunk sliced execution.

Instead of treating SafeTensors, Ternary `.nexus`, and "Fourth Mode" as three disconnected model silos in the UI or runtime:
- **They are consolidated into ONE Universal `.nxm` / `.nexus` Model Family** where every converted model shares a unified identity and displays its supported execution capabilities together on **Tab 02 (`Unified Models`)**.
- **"Fourth Mode"** is evolved into an **execution capability (`Sliced Execution`)** inside that universal format, while **Tab 05** becomes **Sliced Execution & P2P Swarm (`AI Councils & Swarm` in Simple Mode)** dedicated to:
  1. Dynamic Autonomous Resource Governing (`target_cpu_pct`, `target_gpu_pct`, `target_ram_mb`),
  2. `1B`-token project context scaling via Mamba $O(1)$ spatial graphs,
  3. Selectable & randomizable slice execution policy pools (`SliceExecutionPolicy`),
  4. Graphical Custom & Community Quorums + Configurable Domain Safeguards,
  5. Multi-User Connected P2P Full Audit Sweep collaboration.

---

## 2. Target Universal Container Anatomy (Dual SafeTensors-NX + 1.58-Bit Ternary `.nxm` v2)

| Segment / Layer | Purpose | Consolidation Detail |
| :--- | :--- | :--- |
| **Page 0 Superblock (`SEG 0`)** | Container directory & integrity root | 4096-byte header holding `NXM_V2_MAGIC`, encrypted segment mask, global SHA-256 Merkle root, and compatibility alias metadata bridging `.nexus` v1 `NexusManifest` fields (`architecture`, `tokenizer`, `conversion_report`). |
| **Execution DAG (`SEG 1`)** | Multi-mode execution routing | Declares compatible runtime profiles for the *same* artifact: `standard_proxy` (if polyglot GGUF/HF fallback attached), `native_nexus` (monolithic mmap), `mamba_hybrid` (O(1) SSM state), and `sliced_execution` (`M × #B` Shared-Trunk). |
| **Tiled Weights (`SEG 2`)** | **Polyglot SafeTensors-NX + Cell-Major Ternary** | Pads JSON header with `0x20` to exact `4096`-byte page boundaries (`is_safetensors_nx_page_aligned`), allowing standard HuggingFace tooling inspection while housing grouped 1.58-bit `CellMajorMicroCell` blocks + FP16 super-weight outlier table + Neural RAID XOR parity slices. |
| **SSM State Templates (`SEG 3`)** | Mamba-2 & 1B-token context anchors | Stores compact `O(1)` ZOH recurrent state seeds (`<= 16 MiB` per slice) so any slice swap preserves continuity. |
| **Spatial Engram Index (`SEG 4`)** | 1B-token Mamba spatial graph index | Hierarchical `128K`-token chunk index (`MAMBA_SPATIAL_CHUNK_TOKENS`) enabling bounded `< 64 MiB` graph lookup across `1,000,000,000` project tokens. |
| **Safeguard & Verifier Contracts (`SEG 5`)** | Grammar & `nxguard` policy defaults | Signed typed output port schemas (`H_text`, `H_epistemic`, `H_compute_trap`, `H_state_delta`, `H_halt`, `H_pointer`) and domain safeguard profiles. |
| **Multimodal & CoW Episodic Ring (`SEG 6–7`)** | Vision codecs + self-growth CAT | Append-only Mitosis child cells, `.nxskill` delta imports, and surgical unlearning lineages (`surgical_unlearn_by_lineage`). |

---

## 3. Debugging, Conversion Verification & Real-Model Testing Plan

Before making unified `.nxm` v2 the sole default on-disk output for text generation in `NexusEngine`, execute this structured verification funnel:

### Stage 1: Automated Structural & Math Roundtrip Verification (Implemented Live in `v2.9`)
- [x] **Endpoint:** `POST /v1/nexus/format/verify` (`crates/nexus-runtime/src/server.rs`) and Studio `POST /api/desktop/format/verify`. *(2026-12-26: the route exists; the page Models, Runtime shows its result.)*
- [x] **What it executes today:**
  1. [x] Emits a deterministic GGUF v3 fixture (`build_synthetic_transformer_gguf`).
  2. [x] Compiles `.nexus` v1 via `compile_auto` (`QuantPolicy::TernaryHybrid` / user-selected policy) and verifies `NexusFile::open` SHA-256 manifest + mean cosine similarity + compression ratio.
  3. [x] Compiles FFN projections via `compile_ffn_to_cell_major`, verifies every `CellMajorMicroCell::verify_integrity()`, checks Neural RAID parity recovery (`recover_corrupted_cell_from_raid_parity`), writes a 4096-byte page-aligned `SafeTensors-NX` binary (`is_safetensors_nx_page_aligned == true`), and roundtrips `NxmV2Container::to_page_aligned_bytes()` <-> `from_page_aligned_bytes()`.
  4. [x] On-disk verification (`{ "model": "<name>" }`) validates any `.nexus` or `.nxm` file in `models_dir`.

### Stage 2: Streaming Memory-Safe `.nexus` v1 -> `.nxm` v2 Transcoder & Unified Loader
- [x] **Delivered in Stage 2.1 & 2.2 (`UNX-FMT-02`, `UNX-CON-13`):**
  1. [x] **Done 2026-11-24 (`UNX-FMT-02`, [`docs/features/unified-container-loader.md`](../features/unified-container-loader.md)) and extended 2026-11-25 (`UNX-CON-13`):** `nexus_ollama::open_container` and `UniversalContainer::open` ([universal.rs](../../crates/nexus-ollama/src/universal.rs)) inspect magic bytes (`NEXUS\x00\x01\x00`, `NXM\x00\x02\x00\x00\x00`, `SafeTensors-NX`), refuse mislabelled extensions (`CWE-436`), enforce `16 MiB` metadata bounds on `SEG 0`/`SEG 1` (`UNX-GAP-04`), verify `global_merkle_root` (`UNX-SR-06`), and zero-copy map `SEG 2` payloads via `NexusFile::open_range_from_handle` inside `NexusEngine::load_universal` ([engine.rs](../../crates/nexus-runtime/src/engine.rs)).
  2. [x] **Done 2026-11-25 (`UNX-CON-13`):** Streaming `.nxm` v2 compiler (`compile_auto_format(..., OutputContainerFormat::NxmV2)` and `wrap_nexus_v1_into_nxm_v2_streaming`) packages compiled `.nexus` payloads into 4096-byte page-aligned 8-segment `.nxm` v2 containers with constant `256 KiB` copy buffers across CLI (`nexus-ollama compile --format nxm-v2`) and runtime HTTP (`POST /nexus/models/convert`).
- [ ] **Remaining real-model gate (Stage 2.3):** *(2026-12-26: open: one row with its point below.)*
  3. [ ] Validate real open-weight checkpoints (`Qwen2.5-1.5B/7B`, `Llama-3.2-1B/3B`, `Mamba-2.8B`) across every quantization path (`ternary-hybrid`, `ternary-all`, `q8_0`, `q4_0`, `f16`) comparing greedy/seeded logit perplexity & layerwise cosine similarity (`>= 0.96` on ternary-hybrid, `>= 0.999` on q8_0/f16). *(2026-12-26: partial: Qwen2.5-0.5B was measured in ternary form (NXLLM roadmap); the other models and formats were not. It needs large downloads and the PC.)*

### Stage 3: Unified Tab 02 UX Rollout
- [x] **Delivered in `v2.9`:** `Tab 02 (Unified Models)` now presents one unified table showing combined format & execution capabilities (`SafeTensors-NX`, `1.58-bit-ternary`, `mamba-ssm`, `sliced-execution`), populates the Autonomous Governor model selector dynamically from all discovered models, and provides one-click **Verify & Debug Universal Format** diagnostics (`#btn-format-verify-selfcheck` and per-row `Verify` buttons) across Studio, Electron, and Tauri.
- [x] **Next UI step:** Add per-row **Execution Mode Switcher (`Standard | Native Ternary | Mamba Hybrid | Sliced .nxm`)** directly inside each model card row once `NexusEngine::load_universal` executes both `.nexus` and `.nxm` text generation seamlessly. *(2026-12-26: replaced: that table was part of the old Studio, which is gone. Both formats load through `NexusEngine::load_universal`, and the mode is set in NEXUS Desktop, page Runtime, Governor.)*
