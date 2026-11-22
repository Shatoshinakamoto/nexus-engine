# Fourth Model Mode & Next-Generation Container Format: Deep Architecture Brainstorm

**Status: architecture & format brainstorm specification — deliberately holding off on fourth-mode source code implementation while locking down format, execution, and cognitive capabilities.**

This document expands the [Universal Model Package Design](./universal-model-design.md), the [Fourth Package Mode (`nexus-evidence`)](./nexus-evidence-mode.md), the [Nexus-Native Model Research Plan](./nexus-native-model-research.md), and the [Nexus Pulse Frontier](./nexus-native-frontier-architecture.md). It answers two core architectural questions:

1. **Container Format Strategy**: Should we maintain an optimized, backward-compatible fork/extension of HuggingFace `.safetensors` (`SafeTensors-NX`), design a purpose-built next-generation container format (`.nxm` / `.nexus` v2 Cognitive Container), or unify both via a dual-envelope design?
2. **Capabilities Beyond Text Generation**: What concrete model-level and format-level capabilities can we build into the Fourth Model Mode that today's autoregressive text-only Transformer LLMs and flat weight containers simply do not have?

---

## 1. Why Existing Formats (`.safetensors` & `.gguf`) Hit a Structural Wall

Both `.safetensors` and `.gguf` were designed for **static, read-only, text-in / text-out weight arrays**. When moving from a pure next-token text predictor to a **Four-Mode Cognitive & Evidence Architecture**, vanilla `.safetensors` imposes seven hard structural restrictions:

| Restriction in Vanilla `.safetensors` | Why It Blocks Next-Gen Model Capabilities |
|---|---|
| **1. Flat `string -> tensor` key-value map** | No native concept of operator graphs, heterogeneous layer types (e.g., interleaving GQA Attention, Mamba-2 SSD state-space layers, Sparse MoE, and symbolic verification heads), or execution topology. |
| **2. Rigid byte-aligned dtype enum (`F32`, `F16`, `BF16`, `I8`, `U8`, ...)** | No native sub-byte or block-quantized dtypes (`Ternary2BitGrouped` 1.58-bit `{-1, 0, +1}`, `Q4_K_M`, `Q8_0`, or mixed-precision residual tiles). Storing ternary weights in vanilla `.safetensors` requires splitting logical matrices into opaque `U8` code tensors and separate `F32` scale tensors. |
| **3. Monolithic tensor byte ranges (`data_offsets: [start, end]`)** | No first-class 2D/3D **sub-tensor tile index** or **co-located FFN channel shards** (pairing `gate_proj`/`up_proj` rows with `down_proj` columns) for zero-copy per-token micro-routing without strided page faults. |
| **4. No per-chunk cryptographic integrity or provenance** | Vanilla `.safetensors` has no built-in SHA-256 / Merkle tree over tensor tiles, no signed capability manifest, and no content-addressed block deduplication across model variants. |
| **5. Append-hostile static header layout** | The 8-byte header length (`N`) followed by `N` JSON bytes at offset `0` means adding a mutable episodic memory snapshot, learned router calibration, or fast-weight LoRA/IA3 delta requires rewriting the entire multi-gigabyte file. |
| **6. Zero representation for active state or non-parametric memory** | Cannot store persistent Mamba/SSM recurrent state priors ($h_0$), HNSW spatial concept-graph indexes, or pre-verified episodic evidence anchors alongside parametric weights. |
| **7. No native action, grammar, or neuro-symbolic verification contracts** | Today's models treat tool calls, math, and state transitions as raw token strings guessed by the LM head rather than typed, grammar-constrained, host-verifiable operator ports embedded in the model contract. |

---

## 2. Two-Pronged Format Strategy: `SafeTensors-NX` Fork vs. `.nxm` (`NEXUS v2`) Native Container

Rather than choosing between ecosystem interoperability and next-generation capabilities, we can design a **two-tier format architecture** where Tier A is a 100% backward-compatible optimized fork/profile of `.safetensors` and Tier B is our purpose-built page-aligned cognitive container.

### Option A: `SafeTensors-NX` (Maintained Optimized Fork & Superset of `safetensors`)

`SafeTensors-NX` keeps the outer wire format 100% readable by standard `safetensors` parsers (`8-byte LE header size + JSON header + contiguous data buffer`) while extending our maintained fork of the reader/writer with six high-leverage capabilities:

1. **64-Byte Cache-Line & SIMD Page Alignment**:
   - Standard `safetensors` only aligns to 8 bytes. `SafeTensors-NX` pads tensor start offsets (and internal tile boundaries) to **64-byte boundaries** (AVX-512 cache line) or **4096-byte OS page boundaries**, enabling direct zero-copy `mmap` into AVX2/AVX-512/NEON and WGPU/Vulkan host-visible buffers without unaligned loads.
2. **First-Class Sub-Byte & Block-Quantized Dtypes in the Fork + Companion Tensor Fallback**:
   - In standard `safetensors` compatibility mode, a logical tensor `layers.0.mlp.up_proj` is stored as companion `U8`/`F32` entries (`nexus.ternary.codes`, `nexus.ternary.scales`) indexed in `__metadata__["nexus.manifest"]` (as proven in [`research/weight-compiler/prototype_unified_container.py`](../../research/weight-compiler/prototype_unified_container.py)).
   - In our maintained `SafeTensors-NX` fork, native dtypes `T2_GROUPED` (1.58-bit 2-bit packed ternary + inline FP16/FP32 group scales), `Q4_K`, `Q8_0`, and `MXFP4` are recognized directly by the parser with zero key proliferation.
3. **Co-Located Micro-Shard Tile Descriptors (`tile_offsets`)**:
   - Extends tensor metadata with an optional `tiles` table mapping neuron groups / MoE experts to contiguous byte slices containing `[gate_rows || up_rows || down_cols || router_centroid_f16]`. A single sequential OS page read fetches an entire functional FFN micro-expert instead of issuing three scattered strided reads across three matrices.
4. **Embedded Per-Tile Activation Concept Centroids**:
   - Each weight tile carries a compact L2-normalized 64-D or 128-D signature vector in the index tensor (`nexus.routing.centroids`), allowing the runtime's Lookahead Router to score and prefetch active weight tiles *before* loading the layer's heavy weight pages.
5. **Per-Tile Merkle / SHA-256 Integrity Tensor (`nexus.integrity.merkle`)**:
   - Stores a flat array of 32-byte SHA-256 digests (one per 4 MiB page or logical tile), enabling on-demand zero-copy verification of individual streamed shards without hashing a 60 GB file upfront at startup.
6. **Zero-Rewrite Sidecar Overlay Mounting (`.safetensors.nxdelta`)**:
   - Allows the base `.safetensors` file to remain immutable and read-only while mounting an append-only copy-on-write delta file containing calibrated router weights, LoRA/ternary adapters, and spatial context graph snapshots.

### Option B: `.nxm` / `.nexus` v2 (`NEXUS Cognitive Model Container`) — Our Own Next-Gen Format

When we move beyond compatibility with legacy tensor-only loaders, `.nxm` (`.nexus` v2) replaces the flat tensor dictionary with an **8-Segment, 4096-Byte Page-Aligned Cognitive Container** designed specifically for a model that reasons, remembers, routes, verifies, and acts:

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ SEG 0: SUPERBLOCK & CAPABILITY MANIFEST (4096B aligned, SHA-256 + Ed25519)  │
│   - Magic: "NXM\x00\x02\x00\x00\x00" | Mode flags (Modes 1..4)              │
│   - Merkle Root | Hardware Tier Envelope | Required Operator ISA Version    │
├─────────────────────────────────────────────────────────────────────────────┤
│ SEG 1: TYPED EXECUTION DAG (Heterogeneous Operator Graph, not flat layers)  │
│   - Explicit DAG of GQA-Attention, Mamba-2/SSM, MoE, Halting & Escape Nodes │
│   - Per-node precision, KV/state lifecycle, and fallback contracts          │
├─────────────────────────────────────────────────────────────────────────────┤
│ SEG 2: MULTI-VARIANT TILED WEIGHT PAYLOAD (Source + 1.58-Bit Ternary + Q8)  │
│   - Co-located FFN/Expert micro-shards with inline group scales             │
│   - Pre-computed Activation Concept Centroids & Matryoshka rank slices      │
├─────────────────────────────────────────────────────────────────────────────┤
│ SEG 3: STATE & WORKING-MEMORY TEMPLATES                                     │
│   - Learned initial recurrent SSM states (h_0) & bounded Task-State Slots   │
│   - Latent working-memory compression projectors (KV -> recurrent slot)     │
├─────────────────────────────────────────────────────────────────────────────┤
│ SEG 4: MODEL-INTEGRATED SPATIAL ENGRAM & EVIDENCE INDEX                     │
│   - Pre-embedded non-parametric factual/concept graph + provenance digests  │
│   - Decouples static world knowledge from FFN weights                       │
├─────────────────────────────────────────────────────────────────────────────┤
│ SEG 5: TYPED ACTION, GRAMMAR & NEURO-SYMBOLIC VERIFIER CONTRACTS            │
│   - Compiled CFG / JSON-Schema finite-state machines for guaranteed syntax  │
│   - Symbolic <COMPUTE_TRAP> descriptors (exact math, units, logic, AST)     │
├─────────────────────────────────────────────────────────────────────────────┤
│ SEG 6: MULTIMODAL & STREAMING SENSOR CODECS                                 │
│   - Vision patch-graph projectors, audio/event stream encoders, UI/DOM maps │
│   - Missing-modality & temporal-gap tokens                                  │
├─────────────────────────────────────────────────────────────────────────────┤
│ SEG 7: COPY-ON-WRITE EPISODIC & ADAPTER RING (Optional tail / sidecar)      │
│   - Quarantine-verified fast-weight adapters, router updates, rollback log  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Brainstorming Capabilities for the Fourth Model Mode That Today's LLMs Do Not Have

Today's mainstream LLMs are fundamentally **autoregressive next-token text predictors**: every capability—whether arithmetic, factual recall, tool execution, state tracking, or uncertainty estimation—is forced through a single flat vocabulary softmax over text tokens.

For the **Fourth Model Mode (`nexus-evidence` + `Nexus-Native` cognitive architecture)**, we can design the model and its container around **ten capabilities that current text-generation architectures lack**:

### Capability 1: Decoupled Parametric Reasoning Core vs. Non-Parametric Engram Memory
- **The Problem Today**: Modern LLMs use 90%+ of their FFN parameters as a lossy, uneditable associative lookup table for world facts. To remember 10× more facts, industry scales the dense FFN from 7B to 70B to 600B parameters, paying a massive compute tax on *every single token* just to carry static facts in weights.
- **Fourth-Mode Design**: Separate the **Parametric Reasoning & Skill Core** (a compact 1B–7B 1.58-bit ternary + Mamba/Attention hybrid backbone trained purely on logic, syntax, causal state transitions, and tool composition) from the **Spatial Engram & Evidence Segment (`SEG 4`)**.
- **What It Enables**:
  - Factual memories live in an indexed, content-addressed, memory-mapped Engram Graph with cross-attention / gated latent injection into mid-network layers (building on RETRO-style cross-attention + typed provenance).
  - Updating a fact, revoking a document, or mounting a domain pack (e.g., Rust stdlib + security advisories) swaps or updates an Engram Segment in milliseconds **without retraining weights** and **without stuffing 50,000 tokens into the text prompt**.

### Capability 2: Multi-Head Typed Output Ports (Moving Beyond a Single Text Softmax)
- **The Problem Today**: Standard LLMs only have one output: `logits[vocab_size]`. To call a tool, express uncertainty, or update state, the model must emit dozens of fragile JSON text tokens and hope it doesn't hallucinate a closing brace or fabricate a confidence number in prose.
- **Fourth-Mode Design**: Equip the architecture with specialized, lightweight parallel output heads alongside the language head:
  1. **`H_text` (Language Head)**: Standard token generation for human-facing explanation.
  2. **`H_epistemic` (Calibrated Epistemic & Abstention Head)**: Predicts `(p_supported, p_contradicted, p_unknown, entropy_surprisal)` trained directly against ground-truth verification outcomes (not self-reported verbal confidence). When `p_unknown` exceeds a threshold, the runtime automatically triggers retrieval or clarification *before* emitting speculative text.
  3. **`H_compute_trap` (Neuro-Symbolic Escape Hatch Head)**: Emits a latent interrupt signal when the hidden state enters an exact-computation regime (arithmetic, unit conversion, date/time delta, regex/AST check, cryptographic hash), handing the operand embeddings to the host's deterministic engine and injecting the exact result back into the hidden state stream.
  4. **`H_state_delta` (Structured Working-Memory Gate)**: Emits typed `(slot_id, operation: BIND | UPDATE | INVALIDATE | COMPLETE, provenance_ref)` transitions for the bounded recurrent task-state register.
  5. **`H_halt` (Adaptive Compute Depth / Ponder Controller)**: Per-token halting probability allowing trivial tokens (`the`, `;`, closing brackets) to exit after 4–6 layers while routing hard reasoning steps through the full layer stack or recurrent refinement loops.

### Capability 3: Dual-Timescale Stateful Memory ($O(1)$ Fast Synaptic State + Verified Episodic Consolidation)
- **The Problem Today**: Transformers suffer from a brutal dichotomy: either pay $O(N^2)$ attention and $O(N)$ KV-cache RAM growth inside a temporary context window, or lose everything the moment the session resets.
- **Fourth-Mode Design**:
  - **Tier 1 (Fast Intratask State)**: Mamba-2 / SSM recurrent state slots ($O(1)$ memory per token regardless of sequence length) hold active entity bindings, variable values, and active constraints across 100k+ token streams with zero KV-cache explosion.
  - **Tier 2 (Verified Working Ledger)**: Every state transition proposed by the model is mirrored against the host-enforced Task & Constraint Graph (`task_nodes`, `task_edges`) with mandatory provenance IDs (`EC-05`).
  - **Tier 3 (Offline/Idle Quarantine Consolidation)**: During user-authorized idle windows, verified trajectories (where tests passed and provenance was confirmed) can be distilled into reversible, signed `SEG 7` micro-adapters—while failed or unverified trajectories are recorded strictly in Failure Memory so the model never reinforces its own hallucinations.

### Capability 4: Native Causal World-State & Counterfactual Pre-Flight Simulation
- **The Problem Today**: Autoregressive LLMs act "reflexively"—they emit a tool call or code edit token-by-token without simulating whether the action's post-conditions will violate an earlier constraint.
- **Fourth-Mode Design**:
  - Before dispatching any `write` or `destructive` action, the Fourth Mode executes a bounded **Latent Pre-Flight Rollout**:
    - Given `(Current_Task_State, Proposed_Action)`, predict `(Expected_Observation, Constraint_Conflict_Score, Reversibility_Class)`.
    - After the host executes the permitted tool and returns the actual `Observation`, compute the **Causal Prediction Error** ($\Delta_{\text{surprise}} = \text{Observed} \ominus \text{Expected}$).
    - High surprise automatically halts multi-step workflow continuation and forces hypothesis revision instead of blindly charging ahead into a broken loop.

### Capability 5: Hardware-Elastic "Matryoshka" Sub-Network & Micro-Shard Routing
- **The Problem Today**: A model is compiled for one fixed parameter count (e.g., 8B or 70B). If a device only has 4 GB of free RAM, it either fails to load or thrashes swap at 0.05 tokens/sec.
- **Fourth-Mode Design**:
  - Structure weight matrices in `SEG 2` using **Matryoshka Nested Dimension Ordering + Co-Located Sparse Micro-Shards**:
    - The first $d_{\text{core}}$ channels of every FFN/attention projection form a self-contained, independently calibrated "backbone slice" (always resident in fast RAM/VRAM), while outer channels are partitioned into domain-specialized 1.58-bit ternary micro-shards loaded on demand via the Lookahead Router.
    - The same `.nxm` model file can run at **Tier 1 (0.5B active core)** on an ultrabook CPU at high speed, **Tier 2 (2B active core + top-2 micro-shards)** on a 16 GB desktop, or **Tier 3 (full capacity)** on a dual-GPU workstation—dynamically adapting per token to thermal, memory, and target tokens/sec budgets.

### Capability 6: Native Byte/Identifier Exactness & Anti-Paraphrase Copy Pointers
- **The Problem Today**: BPE tokenization splits UUIDs, SHA-256 hashes, file paths, and hex addresses into arbitrary subword fragments, causing LLMs to silently transpose characters (`CWE` IDs, commit hashes, variable names) during generation.
- **Fourth-Mode Design**:
  - Include a **Pointer-Generator / Exact-Span Copy Gate** over active Working Memory and Airlock Artifact slices:
    - When referencing an identifier, path, hash, or numeric literal from an artifact (`artifact://...`), the model can emit an exact byte-span pointer `(source_id, byte_start, byte_len)` resolved deterministically by the runtime rather than re-sampling 16 subword tokens through a noisy temperature softmax.

### Capability 7: Multi-Modal Causal Event Streams with Explicit Missing-Sensor Semantics
- **The Problem Today**: Multimodal LLMs bolt a static image patch encoder onto a text prompt, treating a live computer desktop, terminal stream, or audio feed as disconnected static snapshots and hallucinating details during dropped frames.
- **Fourth-Mode Design**:
  - Represent all inputs as a **Causally Ordered, Host-Timestamped Event Envelope Stream** (`USER_INTENT`, `VISUAL_ROI_DELTA`, `AUDIO_FRAME`, `TOOL_OBSERVATION`, `SENSOR_GAP`, `POLICY_REVOCATION`, `USER_INTERRUPT`).
  - Include explicit `<OBSERVATION_GAP duration_ms=... reason=...>` primitives so the model natively represents *what it could not see* and requests a re-observation rather than hallucinating state across blind spots.

### Capability 8: Built-In Provenance, Contradiction Preservation & Epistemic Lineage
- **The Problem Today**: RAG systems flatten retrieved chunks into a prompt; when two sources disagree or a source is later revoked, the model blends them into an unattributed answer.
- **Fourth-Mode Design**:
  - Every generated claim span in `nexus-evidence` mode is linked to an explicit **Epistemic Lineage Graph** (`supported_by`, `contradicts`, `supersedes`, `computed_by_tool`).
  - When authoritative sources conflict, the Fourth Mode is trained and constrained to surface the conflict (`Source A v1.2 states X, whereas Source B v1.4 states Y`) rather than collapsing them into a single fabricated consensus.

---

## 4. Concrete Comparison: The Four Selectable Model Modes in One View

| Dimension | Mode 1: `safetensors-source` (Preserved Dense / Native Quant) | Mode 2: `safetensors-ternary` (SafeTensors-NX Ternary) | Mode 3: `native-ternary` (`.nexus` v1/v2 Native Ternary) | Mode 4: `nexus-evidence` + `Nexus-Native` (Fourth Model Mode — Planned) |
|---|---|---|---|---|
| **Primary Goal** | 100% faithful source-weight execution with spatial context & chunked loading | Ecosystem-compatible `.safetensors` container holding 2-bit packed ternary codes + F32 scales | Zero-copy 64B-aligned native `.nexus` container with AVX2/NEON/WGPU ternary + MoE + Mamba SSM kernels | Full cognitive system: neural backbone + decoupled Engram memory + neuro-symbolic compute traps + typed action/epistemic heads |
| **Container Format** | `.safetensors` / `SafeTensors-NX` | `SafeTensors-NX` (valid `.safetensors` outer file) | `.nexus` v1 (current) / `.nxm` v2 | `.nxm` v2 Cognitive Container (or `SafeTensors-NX` + `.nxdelta` sidecar) |
| **Weight Math** | FP32 / FP16 / BF16 (or preserved GGUF quants) | 1.58-bit grouped ternary `{-1, 0, +1}` + FP32/FP16 sensitive layers | 1.58-bit grouped ternary `{-1, 0, +1}` + Q8_0/Q4_0/F16 hybrid | Hardware-elastic Matryoshka core + 1.58-bit routed micro-shards + reversible fast-weight adapters |
| **Memory & Context** | Model KV cache + external Track 1 middleware | Model KV cache + spatial context graph snapshot | Attention KV cache + $O(1)$ Mamba/SSM recurrent state | Dual-timescale $O(1)$ task-state slots + non-parametric Spatial Engram Index + host-verified Task Ledger |
| **Exactness & Tools** | Prompted tool calls | Prompted tool calls | Prompted tool calls + middleware Verifier/Airlock | Native `<COMPUTE_TRAP>` escape hatches, pointer-copy spans, epistemic abstention head, and pre-flight causal simulation |
| **Implementation Status** | Prototype container (`prototype_unified_container.py`) + `.safetensors` reader in `nexus-ollama` | Prototype container + grouped ternary kernels in `nexus-ternary-kernels` | **Implemented in source** (`nexus-ollama` + `nexus-runtime` + `nexus-ternary-kernels`) | **Architecture & format planning phase only (no source code yet by design)** |

---

## 5. Pre-Coding Architecture Roadmap for the Fourth Model Mode

Per project direction, **no Fourth Model Mode source code is being written until the architecture specification is locked**. The planned pre-coding design milestones are:

1. **Phase 4A — Lock the `SafeTensors-NX` & `.nxm` v2 Binary Specification**:
   - Finalize the exact JSON/binary schema for `tile_offsets`, co-located FFN micro-shards, per-tile SHA-256 Merkle trees, and `.nxdelta` copy-on-write overlays.
   - Define the formal capability negotiation handshake so any runtime immediately knows which modes (`safetensors-source`, `safetensors-ternary`, `native-ternary`, `nexus-evidence`) and which operator heads a package supports.
2. **Phase 4B — Lock the Neuro-Symbolic Escape Hatch & Multi-Head ABI**:
   - Specify the exact tensor interfaces for `H_epistemic`, `H_compute_trap`, `H_state_delta`, `H_halt`, and byte-span copy pointers so they can first be tested as lightweight heads/adapters on top of an open-weight 1B–3B base model before training a from-scratch foundation checkpoint.
3. **Phase 4C — Lock the Spatial Engram & Quarantine Consolidation Protocol**:
   - Specify how non-parametric Engram nodes (`SEG 4`) are embedded, content-addressed, ACL-scoped, and injected into model layers, and how idle/background consolidation promotes verified episodes without risking recursive hallucination or cross-tenant leakage.
