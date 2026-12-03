# Nexus Universal Model Architecture (`.umf`) & Polyglot Runtime Specification

**Project:** `nexus-engine` — Next-Generation Universal Model Container, Adaptive Middleware & Multi-Backend Runtime  
**Target Google Drive Folder:** `LLM Optimizations/`  
**Document Type:** Master Architectural Blueprint, Capability Applicability Matrix, Security Hardening & Implementation Roadmap  
**Version:** 2.0.0-comprehensive  

---

## 1. Executive Summary & Architectural Evolution

The `nexus-engine` architecture originated with a clear objective: **eliminate single-model bottlenecks and out-of-memory (OOM) crashes on local hardware** by dynamically slicing model layers at prompt-evaluation and execution time, enabling multiple heterogeneous models to coexist and load-balance on a single workstation.

As the local and hybrid AI ecosystem has evolved—spanning **autoregressive LLMs** (GGUF, EXL2), **1.58-bit ternary networks** (BitNet), **linear state-space models** (Mamba/RWKV), **single-pass typed Decision Models** (Jev, Clef, Liquid `d1`), and **multi-step latent Diffusion pipelines** (Flux, Wan 2.1, HunyuanVideo via Safetensors/Diffusers)—a single monolithic inference engine is no longer sufficient.

This specification defines the **Nexus Universal Model Format (`.umf`)** and its **Four-Tier Polyglot Runtime**:

1. **Tier 1 — Adaptive Middleware & Token-Saving Gateway (Inspired by `9router`):** Intercepts incoming OpenAI/Anthropic/Gemini/Ollama wire formats, applies semantic message chunking, `RTK` (Request Token Knife) tool-output compression, `Headroom` context distillation, `PXPipe` multimodal image downscaling, session skill deduplication, and `Caveman`/`Ponytail` output-token compression.
2. **Tier 2 — System-1 Decision & Triage Plane (`Jev` / `Clef` Integration):** Uses ultra-fast, single-forward-pass decision models (`noul`, `choice`, `score`, `box`) to replace slow, brittle LLM-as-a-judge JSON routing, guardrails, and dynamic slice-allocation decisions—generating **zero output tokens**.
3. **Tier 3 — Capability-Aware Auto-Dynamic Slicer & Scheduler:** Preserves and extends `nexus-engine`'s core dynamic layer-slicing innovation, while **strictly scoping** where prompt-time layer slicing is mathematically and architecturally valid (Autoregressive Transformers & SSMs) versus where alternative memory strategies (Sequential Block Offloading / Temporal VAE Chunking) must be used (Diffusion DiTs & Video Models).
4. **Tier 4 — Universal Model Container (`.umf`) & Multi-Backend Execution Plane:** A 64-byte aligned, memory-mapped (`mmap`) polyglot archive that stores multiple native model payloads alongside cross-architecture fusion adapters, dispatching each payload to its native forked open-source runtime (`llama.cpp`, `bitnet.cpp`, `Mamba CUDA/Triton`, `ComfyUI/sd.cpp`, `ONNX/Candle`).

---

## 2. End-to-End System Architecture Diagram

```mermaid
graph TD
    subgraph ClientLayer ["0. Client & Agent Ingress"]
        IDE["Claude Code / Cursor / Cline / Open WebUI / ComfyUI"]
    end

    subgraph Tier1 ["1. Nexus Adaptive Middleware (9router-Inspired Optimization Plane)"]
        WireNorm["Wire Format Normalizer (OpenAI / Claude / Gemini / Ollama)"]
        SecGuard["Auth, Per-Key Quota & Loopback Guard"]
        Chunker["Semantic Message Chunker & Radix KV-Prefix Tree"]
        RTK["RTK (Request Token Knife) & Headroom Context Compressor"]
        PXPipe["PXPipe Multimodal Image Downscaler"]
        PromptMod["Session Skill Deduplicator + Caveman / Ponytail Modifiers"]
    end

    subgraph Tier2 ["2. System-1 Decision & Triage Plane (Zero-Output-Token Routing)"]
        DecisionEng["Jev / Clef / Liquid d1 Decision Engine"]
        OpNoul["noul() — Binary Guardrails & Cache-Hit Gate"]
        OpChoice["choice() — Sub-Model & Tool Dispatcher"]
        OpScore["score() — Complexity & Slice-Priority Scorer (1-5)"]
        OpBox["box() — Visual Region-of-Interest Pre-Cropper"]
    end

    subgraph Tier3 ["3. Nexus Core Orchestrator & Capability-Aware Slicer"]
        CapGate["Architecture Capability Validator"]
        DynSlicer["Auto-Dynamic Layer Slicer (VRAM <-> Pinned RAM DMA)"]
        DiffOffload["Diffusion Sequential Block Swapper & Temporal Tiler"]
        MemPool["Unified Slab/Buddy Virtual Memory Pool (CUDA/ROCm/Metal/Vulkan)"]
    end

    subgraph Tier4 ["4. Polyglot Execution Backends & .umf Container"]
        B_Llama["Forked llama.cpp (GGUF / VLM / Thinking / Tools)"]
        B_BitNet["Forked bitnet.cpp (1.58-bit Ternary LUT Kernels)"]
        B_SSM["Mamba / RWKV Selective-Scan Engine"]
        B_Diff["Headless ComfyUI / sd.cpp (Safetensors Image & Video)"]
        B_Fusion["Cross-Architecture Projection Bridge Engine"]
        UMF[("Universal Model File (.umf) — 64-Byte Aligned mmap")]
    end

    IDE --> WireNorm --> SecGuard --> Chunker
    Chunker --> RTK --> PXPipe --> PromptMod
    PromptMod --> DecisionEng

    DecisionEng --> OpNoul & OpChoice & OpScore & OpBox
    OpChoice & OpScore --> CapGate

    CapGate -->|"Autoregressive / SSM"| DynSlicer
    CapGate -->|"Diffusion / Video DiT"| DiffOffload
    DynSlicer <--> MemPool
    DiffOffload <--> MemPool

    MemPool <--> B_Llama & B_BitNet & B_SSM & B_Diff & B_Fusion
    B_Llama & B_BitNet & B_SSM & B_Diff & B_Fusion -.->|"Zero-Copy mmap"| UMF
```

---

## 3. Middleware & Token-Saving Architecture (Incorporating `9router` Patterns)

To maximize local throughput, prevent context-window overflow, and slash token consumption by **30%–65%**, the Nexus Middleware incorporates and hardens the core architectural innovations proven in `9router` and `9router-extended`:

### 3.1 Five-Stage Prompt & Token Compression Pipeline

1. **RTK (Request Token Knife) — Tool & CLI Output Compression:**
   * **Problem:** Agentic coding and tool loops dump massive raw `git diff`, `grep`, `ls -la`, directory trees, and JSON logs into `tool_result` messages, burning 40%+ of context tokens on boilerplate.
   * **Nexus Implementation:** An AST- and regex-aware pre-tokenizer filter (`nexus_rtk`) inspects all `tool` role payloads. It strips ANSI escape codes, collapses repetitive directory headers, truncates unchanged diff context lines, and deduplicates stack traces before passing text to the backend tokenizer.
2. **Headroom External/Embedded Semantic Compressor:**
   * **Problem:** Long multi-turn histories exceed local VRAM KV-cache budgets, forcing `nexus-engine` to spill layers into slow system RAM.
   * **Nexus Implementation:** When context occupancy crosses a configurable watermark (e.g., `75%` of allocated KV-cache), the middleware routes older conversational turns through an embedded lightweight compression pass (`/v1/compress`), preserving entities, code symbols, and constraints while discarding conversational filler.
3. **Session Skill & System Prompt Deduplication (Snapshot-Cached):**
   * **Problem:** Agent frameworks re-inject 4,000+ tokens of tool schemas and skill definitions on every single turn.
   * **Nexus Implementation:** Inspired by `9router-pro` and `9router-extended`, system prompts and skill blocks are hashed (`BLAKE3`) and snapshot-cached. In multi-turn sessions, duplicate skill injections are stripped from intermediate turns and anchored strictly to the immutable **RadixAttention KV-Cache Prefix Tree**, guaranteeing 100% KV-cache reuse across turns and sub-agents.
4. **PXPipe Multimodal Pre-Processor:**
   * **Problem:** High-resolution screenshots (4K) sent to local VLMs (`Qwen-VL`, `LLaVA`, `Pixtral`) explode visual patch token counts (e.g., 4,000+ image tokens per frame), starving the LLM of reasoning VRAM.
   * **Nexus Implementation:** `PXPipe` intercepts incoming base64/binary images, checks the target VLM's native patch resolution (e.g., $1024 \times 1024$ or dynamic ViT tiles), and downscales/re-encodes oversized images in C++/SIMD before vision-encoder dispatch.
5. **Terse Output Modifiers (`Caveman` & `Ponytail` Modes):**
   * **Problem:** Autoregressive generation (decode phase) is memory-bandwidth bound; verbose explanations waste GPU cycles.
   * **Nexus Implementation:** Configurable wire-aware system prompt modifiers (`LITE`, `FULL`, `ULTRA`) instruct the model to strip conversational pleasantries while strictly preserving code blocks, file paths, and technical accuracy—cutting output token generation by up to **65%**.

### 3.2 Two-Stage Plan-and-Execute Pipeline & Circuit-Breaker Routing

* **Two-Stage Auto-Combo:** For complex coding or reasoning prompts, the middleware automatically splits execution:
  1. **Stage 1 (Plan):** Routes a compressed problem summary to a high-reasoning `thinking` payload inside the `.umf` (e.g., `DeepSeek-R1` or `Qwen3-Thinking` GGUF) with a strict reasoning token budget.
  2. **Stage 2 (Execute):** Passes the structured plan to a high-speed code/ternary payload (`BitNet-1.58b` or `Qwen-Coder`) for rapid token emission.
* **EMA Latency & Health Circuit Breaker:** Tracks exponential moving average ($\alpha = 0.2$) token-per-second (TPS) and thermal/VRAM pressure per backend worker, tripping a circuit breaker if a local slice thrashing event occurs and seamlessly failing over to a lighter quantized payload inside the `.umf`.

---

## 4. Integrating Decision Models (`Jev`, `Clef`, `Liquid d1`) into Nexus

A major blind spot in traditional local LLM routers is using generative text models for **classification, routing, and guardrails** (e.g., asking an 8B LLM to output `{"route": "image_gen", "confidence": 0.9}`). Generative JSON parsing is slow (autoregressive token-by-token decoding), prone to formatting errors, and produces uncalibrated "hallucinated" confidence scores.

### 4.1 What Decision Models Bring to `nexus-engine`

Models such as **TypeSafe's `Jev`**, **Cloudflare's `Clef` (9B Flash & 27B Multimodal)**, and **Liquid AI's `d1`** are **System-1 Decision Models**. Instead of generating prose one token at a time, they evaluate an input state against a set of typed questions in a **single forward pass** and return calibrated probability distributions directly from logits—producing **zero output tokens** in ~35ms–200ms.

They expose four native primitives that map directly into the `nexus-engine` orchestration loop:

| Primitive | Signature | Role in `nexus-engine` Middleware & Slicer |
| :--- | :--- | :--- |
| **`noul()`** | `noul(state, question) -> P(yes)` | **Instant Guardrail & Tool-Trigger Gate:** Evaluates *"Does this prompt require external tool execution or visual generation?"* in 1 forward pass before waking heavy GPU models. |
| **`choice()`** | `choice(state, options[]) -> P(option_i)` | **Sub-Model Payload Router:** Selects which payload inside the `.umf` (`core_reasoner`, `fast_coder`, `flux_image`, `wan_video`) handles the request based on calibrated probabilities. |
| **`score()`** | `score(state, scale=1..5) -> E[score]` | **Dynamic Slice Priority & Thinking-Budget Allocator:** Rates prompt complexity from `1` to `5`. A score of `1.2` allocates minimal VRAM layers and disables `thinking`; a score of `4.8` triggers the Auto-Dynamic Slicer to promote maximum layers into VRAM. |
| **`box()`** | `box(image, target) -> [x1, y1, x2, y2]` | **Multimodal ROI Pre-Cropper (with `PXPipe`):** Locates a described UI element or object in an image *before* running a heavy VLM or Inpainting Diffusion mask, cropping out irrelevant background pixels. |

### 4.2 Local vs. Hybrid Execution of Decision Models

* **Embedded Local Decision Payload:** Open-weight decision/classifier heads (or distilled `Liquid d1` / `Clef-Flash`-style architectures converted to `GGUF` or `ONNX`) can be bundled directly as Payload `0` inside a `.umf` file (`role: "system1_router"`), consuming `< 1.5 GB` VRAM while governing the entire multi-model lifecycle.
* **Cloud Fallback Connector:** If no local decision model is loaded, the middleware can optionally call `Clef` or `Jev` API endpoints via `9router`'s provider translator.

```mermaid
sequenceDiagram
    participant User as Client Request
    participant MW as Nexus Middleware (RTK + Chunker)
    participant Dec as Decision Model (Clef-Flash / Jev)
    participant Slicer as Auto-Dynamic Slicer
    participant UMF as .umf Active Payloads

    User->>MW: Send Prompt + Screenshot
    MW->>MW: Apply RTK Compression + Session Skill Deduplication
    MW->>Dec: Single Forward Pass: choice(route) + score(complexity) + box(target)
    Dec-->>MW: {choice: "vlm_reasoner" (0.94), score: 4.6, box: [120, 80, 900, 720]}
    MW->>MW: PXPipe crops image to [120, 80, 900, 720]
    MW->>Slicer: Request High-Priority VRAM Allocation (Complexity 4.6)
    Slicer->>UMF: Promote VLM + Reasoner Layers 0..56 to VRAM
    UMF-->>User: Stream Concise Response (Caveman Mode)
```

---

## 5. Architecture & Capability Applicability Matrix (Where Dynamic Slicing Works vs. Fails)

A critical architectural lesson from `nexus-engine`'s design history is avoiding **one-size-fits-all runtime assumptions**. Specifically, **prompt-time Auto-Dynamic Layer Slicing** (dynamically splitting contiguous model layers across GPU VRAM and System RAM on a per-prompt basis) behaves radically differently across neural architectures.

### 5.1 Why Dynamic Layer Slicing Works on Autoregressive LLMs / SSMs

* **Sequential Single-Pass Execution:** During token generation, an autoregressive Transformer (Llama, Qwen, Mistral) or SSM (Mamba, RWKV) executes Layer $0 \rightarrow 1 \rightarrow \dots \rightarrow N$ **once per token**.
* **Predictable Latency Trade-off:** If Layers $0..45$ reside in VRAM and Layers $46..63$ reside in pinned System RAM, the CPU computes the final 18 layers once per token. If a concurrent model needs VRAM, `nexus-engine` can dynamically migrate Layers $30..45$ to RAM between prompts without invalidating the model's weights or architecture.

### 5.2 Why Naive Prompt-Time Layer Slicing FAILS on Diffusion & Video Models

* **Iterative Denoising Loop ($20$ to $50$ Steps):** A Diffusion Transformer (Flux.1, SD3.5) or Video DiT (Wan 2.1, HunyuanVideo) does **not** run once per output. It runs the **entire U-Net/DiT stack $30+$ times** for a single image or video clip.
* **The PCIe Thrashing Catastrophe:** If you slice a 24GB Flux or Wan 2.1 model half in VRAM and half in System RAM using `llama.cpp`-style static layer splitting, the engine must stream 12GB of weights across the PCIe bus **30 times per generation** ($360\text{ GB}$ of bus traffic), degrading generation time from 15 seconds to 15+ minutes.
* **Correct Alternative for Diffusion/Video:** Instead of static prompt-time layer slicing, Diffusion backends must use **Sequential Group/Block Offloading** (streaming one transformer block into VRAM, computing it, and overlapping the DMA fetch of the next block on a secondary CUDA stream) combined with **Spatial/Temporal VAE Tiling**.

### 5.3 Master Applicability Matrix by Model Type

| Model Category | Examples | Native Formats | Prompt-Time Auto-Dynamic Layer Slicing? | Optimal Memory & Offload Strategy | Supported Middleware Optimizations |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Standard Autoregressive LLMs** | Llama 3/4, Qwen 2.5/3, Mistral, Gemma | `.gguf`, `.safetensors` | **YES (Primary Target)** — Ideal for dynamic VRAM/RAM layer splitting. | Dynamic Layer Slicing + Radix KV-Cache Sharing. | RTK, Headroom, Skill Dedup, Caveman/Ponytail, Decision Routing. |
| **Thinking / Reasoning LLMs** | DeepSeek-R1, QwQ, OpenThinker | `.gguf` | **YES (With KV-Reservation)** — Must reserve extra VRAM for long `<think>` KV-caches before slicing weights. | Dynamic Layer Slicing + Dynamic Thinking Token Budget Cap. | RTK, Skill Dedup, `score()`-gated thinking depth. |
| **1.58-Bit Ternary Models** | BitNet b1.58, TriLM, Llama3-1.58b | `.gguf` (`I2_S`/`TL1`), `.safetensors` | **YES (High Efficiency)** — Tiny weight footprint allows keeping 100% of layers in VRAM even alongside other models. | Pin full ternary weights in VRAM as always-resident fast worker. | All text optimizations; ideal Stage-2 execution engine. |
| **State-Space & Linear RNNs** | Mamba, Mamba-2, RWKV-v6/v7, Jamba | `.gguf`, `.safetensors` | **YES (With State Pinning)** — Constant $O(1)$ recurrent state makes layer slicing extremely predictable. | Dynamic Layer Slicing + Recurrent State Snapshots in RAM. | Ideal for massive-context document ingestion (`Headroom` alternative). |
| **Decision Models** | Jev, Clef (9B/27B), Liquid `d1` | `.gguf`, `.onnx`, `.safetensors` | **NO (Keep Resident / Small)** — Single-pass latency (<50ms) would be ruined by CPU RAM slicing. | Keep 100% resident in VRAM or dedicated fast CPU AVX-512/AMX path. | Drives middleware `noul`/`choice`/`score`/`box` routing. |
| **Vision-Language Models (VLMs)** | Qwen-VL, Pixtral, InternVL, LLaVA | `.gguf` (`mmproj`), `.safetensors` | **HYBRID** — Slice the **LLM backbone**, but keep the **ViT Vision Encoder** intact during image encoding, then unload ViT. | Ephemeral ViT VRAM allocation + Dynamic LLM Layer Slicing. | `PXPipe` image downscaling + `box()` ROI pre-cropping. |
| **Image Generation (Diffusion)** | Flux.1, SDXL, SD3.5, Lumina | `.safetensors`, `.gguf` (DiT) | **NO (Do Not Use LLM Slicing)** — Iterative denoising causes severe PCIe thrashing if split statically. | **CUDA Stream Sequential Block Offloading** + FP8 quantization + Tiled VAE. | Prompt enhancement via LLM; bypassed by RTK/Caveman text filters. |
| **Video Generation (Temporal DiT)** | Wan 2.1, HunyuanVideo, CogVideoX, LTX | `.safetensors`, `.gguf` | **NO (Do Not Use LLM Slicing)** — 3D spatiotemporal attention requires full-block VRAM residency per step. | **Per-Step Block Swapping + Temporal Frame Chunking + Tiled 3D VAE**. | Prompt expansion + automated VRAM eviction of LLMs before video run. |
| **Audio / Speech (ASR & TTS)** | Whisper, Kokoro, F5-TTS, Mimi | `.gguf`, `.onnx`, `.safetensors` | **NO (Unnecessary)** — Models are compact (80MB–1.5GB) and require real-time streaming latency. | Pin in VRAM or run on dedicated CPU/NPU thread pool. | Voice-to-text ingress into RTK/Decision pipeline. |

---

## 6. Universal Model Format (`.umf`) Binary Specification

The `.umf` format wraps existing open-source weights without forcing destructive re-serialization, using **64-byte aligned offsets** so the runtime can memory-map (`mmap`) each sub-model directly into its native C++/CUDA backend.

### 6.1 Binary Layout & Header Structure

```text
+-----------------------------------------------------------------------------+
| [0x0000] MAGIC: "NEXUSUMF" (8B) | FORMAT_VER: uint32 (4B) | FLAGS: uint32   |
+-----------------------------------------------------------------------------+
| [0x0010] CAPABILITY_BITMASK (uint64):                                       |
|          Bit 0: TEXT_GEN      Bit 1: THINKING      Bit 2: TOOL_CALLING      |
|          Bit 3: VISION_IN     Bit 4: DECISION_SYS1 Bit 5: IMAGE_GEN         |
|          Bit 6: VIDEO_GEN     Bit 7: AUDIO_IO      Bit 8: HYBRID_FUSED      |
+-----------------------------------------------------------------------------+
| [0x0018] MANIFEST_OFFSET (uint64) | MANIFEST_LENGTH (uint64)                |
+-----------------------------------------------------------------------------+
| [0x0028] GRAPH_TOPOLOGY_OFFSET (uint64) | GRAPH_TOPOLOGY_LENGTH (uint64)    |
+-----------------------------------------------------------------------------+
| [0x0038] SIGNATURE_OFFSET (uint64) | PADDING TO 64-BYTE BOUNDARY            |
+-----------------------------------------------------------------------------+
| [0x0040] FLATBUFFERS / JSON MANIFEST & SLICEABILITY METADATA                |
|          - Sub-model IDs, native formats, SHA-256 checksums                 |
|          - Slicing Policy: [DYNAMIC_LAYER_SLICE | BLOCK_STREAM | PINNED]    |
|          - Exact 64-byte aligned byte offsets & lengths                     |
+-----------------------------------------------------------------------------+
| [OFFSET_0] PAYLOAD 0: Decision Router (e.g., Clef-Flash / d1 GGUF/ONNX)     |
+-----------------------------------------------------------------------------+
| [OFFSET_1] PAYLOAD 1: Core Reasoner (e.g., Qwen3-32B-Thinking Q5_K_M GGUF)  |
+-----------------------------------------------------------------------------+
| [OFFSET_2] PAYLOAD 2: Fast Ternary Worker (e.g., BitNet-1.58b I2_S GGUF)    |
+-----------------------------------------------------------------------------+
| [OFFSET_3] PAYLOAD 3: Visual Generator (e.g., Flux.1 / Wan2.1 Safetensors)  |
+-----------------------------------------------------------------------------+
| [OFFSET_4] FUSION ADAPTERS: Cross-Modal Projection Matrices & RMSNorms      |
+-----------------------------------------------------------------------------+
```

### 6.2 Supported vs. Excluded Open-Source Runtimes

* **Bundled Open-Source Backends (Permissive / Isolated):**
  * `nexus_llama_cpp` (MIT): Forked `llama.cpp` exposing granular layer-range VRAM/RAM pointers (`nexus_llama_set_layer_device_map()`) for live prompt-time re-slicing.
  * `nexus_bitnet_cpp` (MIT): Forked `bitnet.cpp` providing 1.58-bit ternary LUT kernels (`TL1`/`TL2`/`I2_S`) sharing `ggml`'s unified memory pool.
  * `nexus_ssm_engine` (MIT/Apache 2.0): Selective-scan CUDA/Triton and `ggml` kernels for Mamba/Mamba-2/RWKV with state-snapshot serialization.
  * `nexus_media_worker` (GPL-3.0 / Apache 2.0): Headless ComfyUI graph executor and `stable-diffusion.cpp` worker, **strictly isolated across a POSIX shared-memory / CUDA IPC process boundary** so GPL-3.0 Python dependencies never contaminate the permissive C++ core.
  * `nexus_onnx_candle` (MIT): Lightweight Rust/C++ execution for Decision Models (`d1`/`Clef` heads), Whisper ASR, and Kokoro TTS.
* **Explicitly Excluded Proprietary Runtimes:**
  * **NVIDIA TensorRT-LLM (`.engine`):** Hardware/CUDA-version locked and proprietary; never bundled.
  * **Apple CoreML (`.mlpackage`):** Proprietary Apple format; macOS builds use `llama.cpp` Metal or `MLX` (MIT) instead.
  * **Encrypted / Closed Cloud Containers:** Rejected by the `.umf` manifest validator because they cannot be introspected, sliced, or checksum-verified.

---

## 7. Model Composition, Homogeneous Merging & Experimental Hybrid Fusion

The `.umf` toolchain (`nexus-cli`) supports three progressive tiers of model customization:

### 7.1 Tier 1: Multi-Model Aggregation (`nexus pack`)
Users combine existing heterogeneous models into a single `.umf` file without modifying weights. The manifest defines routing rules (driven by the embedded Decision Model) so a single endpoint seamlessly handles chat, coding, vision, and video generation while sharing system memory.

### 7.2 Tier 2: Block-Quantized Homogeneous Merging (`nexus merge`)
Users blend two or more models sharing a compatible architecture (e.g., two Llama-3 GGUFs or two Flux Safetensors checkpoints) using **Linear**, **SLERP**, **TIES-Merging**, or **DARE**.
* **In-Place Quantized Math:** To avoid requiring 120+ GB of RAM/disk to dequantize large models to FP16, `nexus merge` dequantizes one `ggml` tensor block at a time inside CPU L2/L3 cache in `FP32`, computes the SLERP/TIES interpolation, and immediately re-quantizes into the target `.umf` stream.

### 7.3 Tier 3: Experimental Cross-Architecture Fusion (`nexus fuse`)
Users can graft layers or hidden states across **different model families** to create experimental hybrid architectures inside a `.umf` container:
1. **SSM-Attention Hybrid Grafting:** Interleave **Mamba-2** layers (for $O(N)$ linear-time ingestion of 256k+ token contexts) with **Transformer GQA Attention** layers (for high-precision in-context recall and tool calling).
2. **LLM-to-Diffusion Latent Bridging:** Connect the final hidden states of a reasoning LLM directly into a Diffusion Transformer's cross-attention conditioning space via a lightweight **MLP Projection Adapter**, bypassing external CLIP/T5 re-tokenization.
3. **Dense-to-MoE Upcycling:** Combine 4 specialized GGUF models (e.g., Code, Math, Creative, Tool-Use) by merging their attention blocks and stacking their Feed-Forward Networks (FFNs) into a Sparse Mixture-of-Experts (MoE) layer governed by a learned top-$k$ router gate.

#### Preventing Activation Collapse in Fused Models:
* **Automated Shape/Dtype Bridge Insertion:** Whenever `nexus fuse` detects a hidden-dimension mismatch (e.g., $d_{\text{model}} = 4096 \rightarrow 3584$) or a paradigm switch (SSM $\rightarrow$ Attention), it automatically injects a `RMSNorm` + Linear Projection Bridge tensor into the `.umf` adapter section.
* **Fast Distillation Calibration (`nexus calibrate`):** Runs a 100-to-500 step lightweight LoRA/bridge alignment pass using `ggml` backward kernels on a small reference dataset to align latent representations before deployment.

---

## 8. Security Hardening & Threat Mitigation Architecture

Because `nexus-engine` merges local model execution, multi-provider routing (`9router` patterns), and dynamic file loading, it must defend against specific attack vectors identified in modern AI gateway CVEs and local model runtimes:

1. **Zero Hardcoded Secrets & Strict Loopback Binding (Mitigating `CVE-2026-49352` Class Flaws):**
   * Never ship a default fallback JWT or session signing secret. On first boot, `nexus-engine` generates a cryptographically random 256-bit secret (`CSPRNG`) stored with `0600` file permissions.
   * Admin dashboards, model-packing endpoints, and configuration APIs bind strictly to `127.0.0.1` (`localhost`) by default, rejecting non-loopback `Host` headers unless explicitly tunneled via mutual TLS (mTLS) or authenticated reverse proxy.
2. **Safe Tensor & `.umf` Deserialization (Zero Pickle Execution):**
   * The `.umf` loader strictly forbids Python `pickle` payloads inside embedded checkpoints. All weights must be raw `GGUF`, `Safetensors`, or `ONNX` flat buffers verified via `SHA-256` manifest hashes and strict bounds-checking on 64-byte offsets prior to `mmap()`.
3. **RTK & Prompt-Injection Sanitization:**
   * When `RTK` compresses `tool_result` outputs (such as untrusted `git diff` or web scrape outputs), it strips control characters and isolates untrusted tool text inside strict XML/role delimiters so malicious repository files cannot hijack `Caveman`/`Ponytail` system prompt modifiers or Decision Model routing gates.
4. **Per-Key Token Quotas & Rolling-Window Rate Limiting:**
   * Adopts `9router-pro`'s exact 24-hour rolling token accounting per API key and per `.umf` capability (preventing runaway agent loops or video-generation floods from exhausting local GPU resources).
5. **IPC Sandbox for GPL / Python Media Workers:**
   * Headless ComfyUI / Python Diffusers workers run under a restricted OS user/sandbox with read-only access to the `.umf` file and tightly scoped POSIX shared-memory buffers, preventing arbitrary custom-node Python scripts from reading API keys or modifying host binaries.

---

## 9. Master Implementation Roadmap & Engineering To-Do Backlog

### Phase 1: Core `.umf` Container & Capability Validator (Weeks 1–3)
- [x] **Spec & Schema:** Finalize the 64-byte aligned `.umf` binary header and FlatBuffers manifest schema, including the `SlicingPolicy` enum (`DYNAMIC_LAYER_SLICE`, `BLOCK_STREAM`, `PINNED`). *(Superseded / no longer aligned with project scope: `.umf` FlatBuffers container replaced by `.nxm` v2.1 + `.nxn` sidecar format in `crates/nexus-ir` and `crates/nexus-runtime`.)*
- [x] **Zero-Copy Packer (`nexus pack`):** Build the C++/Rust CLI tool that bundles `.gguf`, `.safetensors`, and `.onnx` files into a `.umf` archive with `BLAKE3`/`SHA-256` integrity trees. *(Completed / superseded by `.nxm` / `.nexus` zero-copy packer & `nexus-ir` converter with SHA-256 manifest verification.)*
- [x] **Capability Gatekeeper:** Implement startup introspection that automatically disables prompt-time layer slicing for Diffusion/Video payloads and routes them to the Sequential Block Offloader. *(Completed via `nexus-detect` + `nexus-runtime` `NRT` capability router.)*

### Phase 2: Forked Backends & Unified Slab Memory Pool (Weeks 4–7)
- [x] **Unified VRAM/RAM Slab Allocator:** Build a 64MB-block buddy/slab allocator in `NexusCore` to eliminate VRAM fragmentation during dynamic layer promotion/demotion. *(Completed via `MemoryArbiter` & paged KV pool in `crates/nexus-runtime` / `NFL-1`.)*
- [x] **`llama.cpp` & `bitnet.cpp` C-ABI Forks:** Expose `nexus_set_layer_residency()` and shared `ggml` context pools so GGUF and 1.58-bit ternary models share VRAM seamlessly. *(Superseded / no longer aligned with project scope: replaced by pure-Rust `nexus-runtime`, `nexus-ternary-kernels`, and `NFL-1` native GGUF/ternary execution with zero C++ forks.)*
- [x] **Auto-Dynamic Slicer Port:** Integrate `nexus-engine`'s prompt-time telemetry estimator to dynamically balance LLM/SSM layers between GPU VRAM and pinned Host RAM when concurrent workloads arrive. *(Completed via `RCR` Rubik's Cube slice scheduler & `NNS-9` elastic residency pool.)*
- [x] **Out-of-Process Media Bridge:** Build the CUDA IPC / POSIX `shm` bridge for `stable-diffusion.cpp` and headless ComfyUI workers with per-step block offloading. *(Superseded / delivered via Candle SD2/Flux/TTS native Rust runtime in `NRT-7` + isolated `voice_clone_worker` subprocess in `OGEC` / `SWP-B6`.)*

### Phase 3: `9router`-Inspired Middleware & Decision Model Plane (Weeks 8–10)
- [x] **Middleware Token-Saving Pipeline:** Implement `RTK` tool-output filters, `PXPipe` SIMD image downscaling, `BLAKE3` session skill deduplication, and `Caveman`/`Ponytail` prompt modifiers. *(Completed via `RTK` + `Airlock` + `Context Packer` + `PKV-01` in `crates/nexus-airlock`, `crates/nexus-packer`, and `crates/nexus-proxy`.)*
- [x] **RadixAttention KV-Prefix Cache:** Implement shared read-only KV-cache prefix trees across concurrent sub-agents. *(Completed via `PKV-01` prefix KV cache & `RCR-2`–`RCR-3` per-session KV paging.)*
- [x] **System-1 Decision Model Integration:** Embed a lightweight local Decision Model (`d1`/`Clef-Flash` class) supporting `noul()`, `choice()`, `score()`, and `box()` to drive routing, thinking budgets, and slice priorities in `< 50ms`. *(Completed / superseded by `nexus-runtime` hybrid tool router, `ThalamusMux` / `NNS` gating, and `nexus-proxy` engram routing.)*

### Phase 4: Merging, Hybrid Fusion Lab & Security Audit (Weeks 11–14)
- [x] **Block-Quantized Merge Engine (`nexus merge`):** Implement L2-cache `FP32` SLERP/TIES/DARE merging directly on quantized `ggml` blocks. *(Completed via `merge_native` in `crates/nexus-runtime` and `claude-ui` Merge Lab.)*
- [x] **Cross-Architecture Fusion Engine (`nexus fuse` & `nexus calibrate`):** Build automated `RMSNorm` + Linear Projection bridge insertion and the 100-step distillation calibration loop for Mamba+Transformer and LLM+Diffusion hybrids. *(Completed via `fuse_native` + `/v1/nexus/jobs/fuse` and measured on 36B/671B fusion benchmarks.)*
- [x] **Security Hardening Pass:** Enforce CSPRNG secret generation, strict `127.0.0.1` admin binding, zero-pickle validation, and rolling 24-hour per-key token quotas. *(Verified on local runtime/proxy/gateway in `2026-12-02_204705Z_security-tier5_4eb55d3` and `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`; multi-key rolling quotas owned by P2P-AI Go gateway per `ADR-031`/`ADR-038`.)*