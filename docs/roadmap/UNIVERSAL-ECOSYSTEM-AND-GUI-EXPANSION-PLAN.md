# Universal Cross-Category Roadmap, GUI & Website Expansion Plan (`UEG-*` / `GUI-EXP-*`)

Date: 2026-12-17. Created to synthesize every active goal stream in `nexus-engine` (`NRT`, `NFL-1..15`, `RCR`, `NNS`, `OGEC`, `MPI/MPX`, `SWM`, `NT`, `SWP`, `MDC`, `ALR`, `DRV/BENCH/DIAG`, `DEV/CLI`, `RTM`, `LAT`, `CWF`, `DOC`, `DBA`, `QAH`, `ARX`, `LRN`, `EMB`, Fourth Mode `CAP-*`, and `NXDB` integration), unify shared primitives across all categories, and define creative, high-leverage next-generation capabilities for both the **NEXUS Engine Desktop GUI** and the **Vercel Documentation Site** (`nexus-engine-docs`).

---

## 1. Cross-Category Universal Unification Matrix

Across 23+ roadmap plans, six foundational primitives recur in every subsystem. Making them **universal contracts** eliminates duplication and lets every new model format (`NFL-9..15`), runtime mode, and UI surface inherit safety, provenance, and observability automatically:

| Universal Primitive | Unifies Across Categories | Shared Contract / Target |
|---|---|---|
| **U-1 · Universal Model Artifact Bus (`NFL-1..15`)** | `NFL`, `NRT`, `OGEC`, `DBA`, `NXDB-60`, `SWM` | Every model format — GGUF, safetensors, `.nxm` v2.1 polyglot, `.dbrt`, `NXDB-60` partitions, Mamba/SSM, Spatial/Graph, ONNX, Tool-calling, Ternary `I2_S`/`TQ1_0`/`TQ2_0`, and Any-to-Any Omni — resolves through `nfl_formats::probe_nfl_artifact` + region-backed `NexusFile` with identical SHA-256 identity and licence metadata. |
| **U-2 · Universal Safety & Airlock Envelope** | `ARX`, `NXDB-9`, `SWM`, `DEV`, `MPI`, `EMB` | One fail-closed policy pipeline combining locked `child_safety` (D10), OWASP LLM01 untrusted-data fencing, CWE-22 path confinement, CWE-502 pickle refusal, and per-call human approval across Chat, Sweeps, MCP-NX, LoRA, and Swarms. |
| **U-3 · Universal Telemetry & `.nxrepro` Time-Travel Bus** | `CAP-426`, `DRV`, `LAT`, `RCR`, `QAH`, `TEST-HISTORY` | Every inference, sweep, training step, and agent turn emits structured telemetry to `/v1/nexus/telemetry/stream` and can snapshot a deterministic `.nxrepro` replay capsule. |
| **U-4 · Universal Storage-Physics & Wear Guard** | `DRV`, `SWP`, `NXDB-1..4/16`, `MDC` | Physical-disk detection (`pdN`), RAM/VRAM ceiling negotiation (`memory_arbiter`), daily TBW wear budgets, and `gpu_safety` TDR caps govern every large-model sweep, cache, and database write uniformly. |
| **U-5 · Universal Latent & Context Exchange** | `MPI/MPX`, `NNS`, `CAP-438`, `NXDB-6`, `EMB` | Focal cited context (`nxdb compose`), KV prefix caches, SSM recurrent state snapshots (`.ssmstate`), and cross-model latent anchor packets share one versioned envelope. |
| **U-6 · Universal Provenance & Signed Ledger** | `NFL-6`, `NT`, `SWM`, `LRN`, `DOC`, `CWF` | Every weight slice, adapter (`.nxu`), lesson bundle, and benchmark artifact carries a verifiable SHA-256 + Ed25519 receipt archived in `HistoryTest/runs/`. |

---

## 2. Unrestricted Creative Universal Roadmap Expansions (`UEG-1`..`UEG-12`)

| ID | Capability | Scope & Why It Fits NEXUS Engine | Status |
|---|---|---|---|
| `UEG-1` | **Universal Any-to-Any Duplex Cortex** | Fuse `OGEC` (audio/vision/image/video), `NFL-14` (omni models), and `MPI` (mid-prompt injection) into a single full-duplex stream where voice, screen frames, 3D spatial state, and tool calls interrupt or steer generation mid-token without restarting prefill. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-2` | **Live Speculative Multi-Architecture Shadow Drafting** | Pair a tiny 1.58-bit ternary (`NFL-13`) or Mamba-2 (`NFL-9`) draft model with a giant MoE/dense verifier (`NFL-3`) over shared `NXDB-60` partitions for 2–4× faster local decode with exact token-distribution equivalence. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-3` | **Spatial & 3D World-Model Runtime (`NFL-10`)** | Execute GNN, JEPA spatial world models, and 3D Gaussian Splatting scene graphs natively alongside LLM reasoning so agents can query 3D geometry, robotics kinematics, and visual UI atlases directly. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-4` | **Hardware-Adaptive Layer Auto-Compiler** | Profile the host machine once (`nxdb detect`, `nexus-fit`, `gpu_safety`) and automatically compile per-layer execution plans mixing AVX2 ternary, Q4_K/Q6_K CPU, Vulkan/ROCm/CUDA GPU offload, and NVMe streaming under strict TDR and thermal budgets. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-5` | **Branching Time-Travel Inference & `.nxrepro` Diffing** | Fork any live generation at any token index into parallel counterfactual branches (different temperature, injected constraint, or model) sharing zero-copy paged KV/SSM states, and export reproducible `.nxrepro` capsules. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-6` | **Zero-Copy Shared-Memory Tensor & Knowledge Mesh** | Connect `nexus-runtime`, `nxdb`, `nexus-p2p-network`, and `nexus-p2p-ide` over a bounded loopback/shared-memory ring so multi-GB model partitions and focal knowledge passages move with zero JSON serialization overhead. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-7` | **Autonomous Self-Healing Benchmark & Regression Sentinel** | Background opt-in verifier that runs bounded `HistoryTest` micro-benchmarks when a new model, kernel, or `.nxu` adapter lands, automatically flagging throughput regressions, accuracy drops, or safety-guard drift. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-8` | **Composable Polyglot Model Pipelines (`.nxm` v2.2 DAGs)** | Extend `.nxm` v2.1 composites into declarative multi-model DAGs (e.g., Whisper ONNX -> Mamba router -> Ternary coder -> Qwen3Guard verifier) packaged in one signed, licence-audited container. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-9` | **Continuous On-Device Micro-LoRA & Experience Consolidation** | Combine `LRN` verified fixes, `NXDB-30` episodic consolidation, and `NT` `.nxu` updates under strict TBW wear budgets so local models safely specialize on user-approved repository conventions overnight. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-10` | **Cryptographic Provenance & Licence-Aware Inference Firewall** | Enforce SPDX licence compatibility (`UNX-CMP-12`) and Ed25519 weight/adapter verification at load time, attaching tamper-evident `served_model_engine` + Merkle provenance headers to every API response. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-11` | **Cross-Model Latent Telepathy (`CAP-438` Productionization)** | Generalize `AnchorMap` subspace translation so heterogeneous specialist models (code, math, vision, tool-planner) exchange compact 512-D latent states instead of verbose intermediate text chains. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UEG-12` | **Personal Air-Gapped Sovereign AI OS Mode** | One-switch offline mode verifying zero outbound sockets, local `NXDB` stores, local `NFL` models, and local MCP-NX tool sandboxes for high-assurance engineering and private research. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |

---

## 3. Creative Desktop GUI & Website Expansions (`GUI-EXP-1`..`GUI-EXP-10`)

Applies to both the **NEXUS Engine Desktop App** (`claude-ui` / `claude-rust` Tauri shell) and the **Vercel Documentation Site** (`nexus-engine-docs-sigma.vercel.app`):

| ID | Surface | Creative Feature |
|---|---|---|
| `GUI-EXP-1` | Desktop GUI + Website | **Visual Model & Pipeline Node-Graph Studio**: Drag-and-drop canvas to wire `NFL` models (GGUF, Mamba, ONNX, Ternary, Omni), `NXDB` knowledge stores, `MCP-NX` tool airlocks, and safety guards into live executable `.nxm` DAGs with real-time token/byte flow animation. |
| `GUI-EXP-2` | Desktop GUI + Website | **Live 3D Rubik's Cube & Hardware Roofline HUD**: Embed a lightweight live WebGL/SVG telemetry viewport in Desktop Runtime showing active layer slices, GPU VRAM vs RAM vs NVMe-TBW wear gauges, TDP/thermal headroom, and tok/s vs physics roofline ceiling. |
| `GUI-EXP-3` | Desktop GUI | **Interactive Mid-Prompt Steering & Branch-Tree Timeline**: Scrub any streaming answer like a video timeline, inject mid-prompt corrections at an exact token, fork parallel model branches side-by-side, and compare grounded evidence spans. |
| `GUI-EXP-4` | Desktop GUI | **Universal Format Inspector & One-Click Model Workbench**: Drop any `.gguf`, `.safetensors`, `.onnx`, `.nxm`, `.dbrt`, `.ply`, llamafile, or `NXDB-60` folder onto the Desktop window to inspect `probe_nfl_artifact` results, modalities, tool-calling templates, ternary/K-quant layout, and SPDX licence compatibility instantly. |
| `GUI-EXP-5` | Desktop GUI | **Multi-Model Split-Screen Arena & Blind Diff Grader**: Run 2–4 local/P2P models side-by-side on the same prompt or codebase task with live tok/s, TTFT, memory footprint, and one-click `.nxrepro` benchmark export. |
| `GUI-EXP-6` | Desktop GUI + Website | **Safety Guard & Child-Safety Lock Audit Console**: Visual dashboard showing locked `child_safety`, switchable topic guards, TTL expiring overrides (`NXDB-9g`), and live prompt/output evaluation scores. |
| `GUI-EXP-7` | Desktop GUI | **Embodied Screen-Atlas & Agent Mission Deck**: Unified view of `EMB` / `NXDB-58.*` agent trails, calibrated wait distributions, Wilson competence bars, code-graph call trees, and per-run sandbox approval cards. |
| `GUI-EXP-8` | Desktop GUI | **`.nxm` / `.nxu` Quantize, Merge & Grow Studio**: Visual wizard for merging models, pruning/growing MoE experts, packing 1.58-bit ternary slices, and previewing predicted RAM/VRAM fit (`nexus-fit`) before writing a single byte. |
| `GUI-EXP-9` | Website (`nexus-engine-docs`) | **Interactive Format & Roofline Calculator + Live Loopback Lab**: Let visitors pick their CPU/GPU/RAM/NVMe + any `NFL-1..15` format directly on the docs site to compute theoretical tok/s, RAM footprint, and exact CLI/HTTP snippets, or connect to `127.0.0.1:11436` for live diagnostics. |
| `GUI-EXP-10` | Website (`nexus-engine-docs`) | **Unified Ecosystem Cross-Search & Visual Lab Sandbox**: Link every roadmap item (`NFL-9..15`, `UEG-1..12`, `NXDB-*`, `UP2P-*`, `UIDE-*`) directly to its interactive 3D Visual Lab, measured `HistoryTest` run, and runnable example app. |
