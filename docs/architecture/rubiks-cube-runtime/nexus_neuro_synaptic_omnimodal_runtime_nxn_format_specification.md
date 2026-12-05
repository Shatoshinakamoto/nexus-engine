# 04: The Nexus Neuro-Synaptic Runtime (NNSR) & `.nxn` Model Format Specification

**Target Repository:** `Shatoshinakamoto/nexus-engine`  
**Recommended Location:** `docs/architecture/04_NEXUS_NEURO_SYNAPTIC_RUNTIME_AND_NXN_FORMAT.md`  
**Ecosystem Formats Supported:** `.nexus`, `.nxm`, `.nxu`, and **`.nxn` (Nexus Neuro-Synaptic Container)**  
**Core Thesis:** Replacing dense, clock-locked, uniform matrix sweeps with **Bio-Inspired Event-Driven Spiking Graphs, Thalamocortical Routing, Predictive Coding, and Zero-Waste Sparse Execution** across all modalities (Text, Vision, Audio, Video, Action/Tools) in a single unified runtime.

---

## 1. Why "Nexus": Unifying Bio-Computational Neuroscience & Systems Engineering

### 1.1 The Flaw in Modern Transformer & Multimodal Runtimes
Today's AI architectures rely on **brutally dense, synchronous, homogeneous execution**:
1. **100% Activation Tax:** Whether predicting a trivial punctuation token (`","`) or solving an integral, every single parameter across all layers fires on every forward pass. The human brain ($~20\text{W}$ power budget, $86\text{B}$ neurons) activates only **$1\%–4\%$ of its neurons** at any instant via **sparse action potentials (spikes)** and **lateral inhibition**.
2. **Siloed Modality Runtimes:** Text LLMs, Vision Encoders (ViT), Diffusion Image/Video Generators, Audio Codecs (Whisper/TTS), and Tool Executors run as disconnected engines with redundant tokenizers, bloated cross-attention bridges, and duplicated memory copies.
3. **Slow Backpropagation-Only Learning:** Traditional models require massive global gradient sweeps across frozen graphs to learn. Biological nervous systems learn continuously and rapidly via **Local Hebbian Plasticity**, **Spike-Timing-Dependent Plasticity (STDP)**, and **Predictive Coding Error Propagation**—updating only the exact synapses that failed to predict an incoming sensory signal.
4. **Polling & Busy-Wait Resource Waste:** Standard runtimes burn CPU/GPU cycles executing zero-padded tensors, redundant memory allocations, and idle spin-locks instead of operating as an **interrupt-driven nervous system**.

### 1.2 The Nexus Vision
**Nexus** means *a central connection point linking distinct systems*. The **Nexus Neuro-Synaptic Runtime (NNSR)** scaffolds directly on top of the **Rubik's Cube Dynamic Tensor Slicing** engine (`01`–`03`) to transform `nexus-engine` into a **living, event-driven, omnimodal nervous system**:
- **Zero-Waste Sparse Execution:** Compute only happens when an activation crosses a dynamic membrane threshold ($\theta_i$) or generates a **Prediction Error ($\epsilon$)**. Silence = **0 FLOPs, 0 Memory Bus Reads**.
- **Unified Omnimodal Cortex:** Text, Vision, Audio, Video, and Tool/Motor signals are normalized at the sensory boundary into a single **Universal Spatio-Temporal Spike/Latent Bus**, routed dynamically through specialized cortical columns inside one resident weight lattice.
- **Fast Online Synaptic Learning:** Combines classical gradient-compatible tensor compatibility (`.nexus` / `.nxm` / `.nxu` weights) with fast **Three-Factor Neuromodulated Hebbian Updates** stored in lightweight `.nxn` plasticity overlays.

---

## 2. Core Bio-Computational Principles Mapped to `nexus-engine`

| Biological Nervous System Mechanism | Neuroscience & fMRI / Connectome Basis | `nexus-engine` Runtime Implementation | Resource & Speed Optimization |
| :--- | :--- | :--- | :--- |
| **Action Potentials & Threshold Firing** | Neurons integrate inputs into membrane potential $V_m(t)$ and fire *only* when $V_m(t) \ge V_{\text{th}}$. | **Threshold-Gated Sparse Kernels:** Skip matrix rows/columns where incoming activation energy $\|x_i\|_2 < \tau_{\text{fire}}$. | Eliminates $70\%–92\%$ of redundant MAC/FMA operations per cycle. |
| **Predictive Coding (Friston / Rao-Ballard)** | Higher cortical areas send *predictions* down; lower areas send *only prediction errors* ($\epsilon = x - \hat{x}$) up. | **Delta-Only Residual Propagation:** If a video frame, audio chunk, or context prefix matches prediction within $\delta$, skip deep-layer recomputation. | Massive speedup on streaming video, audio, and multi-turn chat. |
| **Thalamocortical Sensory Gating** | The Thalamus routes raw sensory streams (visual, auditory, somatosensory) to specialized cortical columns and suppresses noise. | **Thalamic Router (`ThalamusMux`):** Sub-millisecond lightweight dispatcher routing modality packets to active Rubik's Cube slices. | Eliminates bloated monolithic multimodal encoders; unifies all modalities. |
| **Lateral Inhibition (Winner-Take-All)** | Firing neurons inhibit neighbors via GABAergic interneurons to sharpen signal-to-noise ratio. | **Top-$K$ Dynamic Column Competition:** Competing expert slices suppress low-confidence branches mid-layer before FFN expansion. | Prevents combinatorial compute explosion; sharpens tool/action selection. |
| **Myelination & Reflex Arcs** | Frequently used neural pathways become myelinated (up to $100\times$ faster conduction) and bypass conscious cortex via spinal reflex arcs. | **Myelinated Fast-Path Cache:** Frequently traversed slice routes & tool patterns compile into fused zero-hop SIMD/GPU micro-kernels. | Sub-millisecond responses for routine intents, tools, and common tokens. |
| **STDP & Neuromodulated Plasticity** | Synapses strengthen when pre-synaptic spikes precede post-synaptic spikes ($\Delta t > 0$), gated by dopamine/acetylcholine salience signals. | **Fast Online Plasticity Delta (`.nxn`):** Instant session/task adaptation via local rank-1 Hebbian trace updates without full backprop. | Real-time learning from user corrections in milliseconds on CPU/GPU. |

---

## 3. Unified Omnimodal Cortex Architecture (One Runtime for Everything)

Instead of separate text, vision, audio, video, and tool pipelines, `nexus-engine` treats every modality as **spatio-temporal spike/latent packets** entering a single **Thalamocortical Hub** that dynamically dispatches work across the **Rubik's Cube Stationary Weight Lattice**:

```
====================================================================================================
                  NEXUS NEURO-SYNAPTIC OMNIMODAL RUNTIME (NNSR) ARCHITECTURE
====================================================================================================

  [ SENSORY RECEPTORS (Zero-Copy Ring Ingestion — Event-Driven, Zero Polling) ]
   ├── Text / Code Stream   ──► [ Tokenizer / Byte-Spike Transducer ] ──┐
   ├── Vision / Video Feed  ──► [ Predictive Patch Delta Encoder    ] ──┼──► (Sensory Spike Packets)
   ├── Audio / Voice Stream ──► [ Cochlear Filterbank / Codec Spike ] ──┤
   └── Tool / Environment   ──► [ Structured Schema / Motor Feedback] ──┘
                                                                        │
                                                                        ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│  1. THALAMIC ROUTER & PREDICTIVE CODING GATE (O(1) Salience & Surprise Filter)                   │
│                                                                                                  │
│   * Computes Surprise Signal:  ε = || Incoming_Sensory_Packet - TopDown_Prediction ||            │
│   * If ε < Threshold (Redundant frame/silence/boilerplate): SUPPRESS -> 0 Compute Cycles!        │
│   * If ε >= Threshold: Route only Delta-Error ε to relevant Cortical Columns in Rubik's Cube     │
└───────────────────────────────────────────────┬──────────────────────────────────────────────────┘
                                                │ Sparse Event Dispatches (Only Active Channels)
                                                ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│  2. CORTICAL COLUMN LATTICE (Built atop Rubik's Cube 3D Stationary Tensor Slices)                │
│                                                                                                  │
│   ┌───────────────────────┐ ┌───────────────────────┐ ┌───────────────────────┐                  │
│   │  Linguistic / Logic   │ │  Visuo-Spatial &      │ │  Acoustic / Temporal  │                  │
│   │  Columns (Text/Code)  │ │  Diffusion Columns    │ │  Wave Columns (Voice) │                  │
│   └───────────┬───────────┘ └───────────┬───────────┘ └───────────┬───────────┘                  │
│               └─────────────────────────┼─────────────────────────┘                              │
│                                         ▼                                                        │
│                    [ ASSOCIATION CORTEX (Cross-Modal Binding Workspace) ]                        │
│       * Lateral Inhibition (Top-K Winner-Take-All suppresses weak pathways mid-sweep)            │
│       * Myelinated Reflex Arcs (Fused fast-paths bypass deep layers for known patterns)          │
└───────────────────────────────────────────────┬──────────────────────────────────────────────────┘
                                                │ Action Potentials / Decoded Latent Commands
                                                ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│  3. MOTOR & EFFERENT CORTEX (Unified Generative & Action Output)                                 │
│   ├── Text / Reasoning Tokens  ──► Streaming Token Out                                           │
│   ├── Image / Video Latents    ──► Sparse Denoising Slice Execution (Only changed regions!)      │
│   ├── Voice / Audio Waveforms  ──► Streaming Neural Vocoder Spike Synthesis                      │
│   └── Tool / API Motor Calls   ──► Direct Execution + Proprioceptive Feedback Loop to Thalamus   │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### How One Runtime Handles Every Modality Without Bloating RAM/VRAM:
1. **Shared Association Core + Specialized Sensory/Motor Projections:** $80\%+$ of cortical reasoning parameters (logic, causality, spatial relationships, temporal ordering) reside in the **shared stationary weight lattice**. Modality-specific sensory receptors (vision patches, cochlear audio frames) and motor effectors (image/video patch decoders, audio synthesis heads) occupy modular `.nxn` cortical columns that stay **unmapped/cold** until a sensory spike of that modality arrives.
2. **Predictive Video & Image Generation:** When generating or processing video, traditional models re-render all pixels every frame. Using **Predictive Coding**, `nexus-engine` only fires cortical slices for spatial patches where motion or semantic change ($\epsilon > \tau$) occurs—cutting video processing and generation compute by **$5\times–15\times$**.
3. **Full-Duplex Voice & Tool Execution:** Because execution is asynchronous and interrupt-driven (Safe Mutation Windows), the **Acoustic Column** can listen and detect user interruption *while* the **Linguistic Column** is speaking and a **Motor Column** is executing a tool call—just like human conversation.

---

## 4. Mathematical Formulation: Bio-Spiking & Predictive Tensor Execution

### 4.1 Leaky Integrate-and-Fire (LIF) Tensor Gating
For any neuron group / channel slice $j$ at runtime tick $t$, membrane potential $U_j(t)$ integrates incoming synaptic current $I_j(t) = W_j x(t)$ with decay factor $\beta \in (0, 1)$:

$$U_j(t) = \beta U_j(t-1) + I_j(t) - S_j(t-1) V_{\text{th}}$$

$$S_j(t) = \Theta\big(U_j(t) - V_{\text{th}}\big) = \begin{cases} 1, & \text{if } U_j(t) \ge V_{\text{th}} \quad \text{(Fire Sparse Kernel)} \\ 0, & \text{otherwise} \quad \text{(Zero-Compute Skip)} \end{cases}$$

### 4.2 Predictive Coding Error Propagation
Instead of passing full activation tensor $X^{(\ell)}$ from layer slice $\ell$ to $\ell+1$, each slice maintains a lightweight top-down prediction $\hat{X}^{(\ell)} = P^{(\ell)} X^{(\ell+1)}$ and transmits only the **Surprise Residual**:

$$\epsilon^{(\ell)} = X^{(\ell)} - \hat{X}^{(\ell)}$$

If $\|\epsilon^{(\ell)}\|_{\infty} < \delta_{\text{tol}}$, downstream layer slice $\ell+1$ reuses its cached state—turning static video frames, silent audio intervals, and repetitive boilerplate tokens into **near-zero CPU/GPU work**.

### 4.3 Fast Three-Factor Online Synaptic Learning (STDP + Neuromodulation)
To learn rapidly during runtime without expensive global backpropagation:

$$\Delta W_{ij}^{\text{plastic}} = \eta \cdot \underbrace{M(t)}_{\text{Neuromodulator (Reward/Error)}} \cdot \underbrace{e_{ij}(t)}_{\text{STDP Eligibility Trace}}$$

- **$e_{ij}(t)$:** Tracks local pre-synaptic and post-synaptic spike coincidence (`pre_spike * post_spike`).
- **$M(t)$:** Global scalar surprise/reward signal (e.g., user correction, tool execution success/failure, or prediction mismatch).
- Updates are written directly into a compact, isolated **Session Plasticity Buffer** inside the `.nxn` runtime without corrupting the frozen base weights.

---

## 5. Anti-Bloat & Zero-Waste Runtime Design Principles

To ensure `nexus-engine` achieves maximum speed on modest hardware without falling into the resource traps of modern AI frameworks, all code in the repository must adhere to these **Six Iron Laws of Resource Efficiency**:

1. **Zero-Polling / Pure Interrupt-Driven Execution:**
   - Never spin-wait on idle threads, empty token queues, or inactive modalities. Inactive cortical columns consume **0% CPU** and remain unpaged via OS `mmap` hints (`MADV_DONTNEED` / `MADV_WILLNEED` prefetching ahead of the Rubik's Cube slice cursor).
2. **Compute-on-Surprise Only (No Dense Zero-Multiplies):**
   - Any tensor block whose activation energy or prediction error falls below $\tau_{\text{fire}}$ is skipped at the block-descriptor level before touching SIMD/Tensor-Core pipelines.
3. **Zero-Copy Arena & Ring-Buffer Lifecycle:**
   - All sensory inputs (audio PCM, video frames, token IDs) and intermediate slice residuals live in pre-allocated, cache-line-aligned (`64-byte`) lock-free ring buffers. Zero `malloc`/`free` calls inside the hot execution loop.
4. **Myelinated Path Compilation (JIT / Graph Fusion):**
   - When the runtime observes a repeated multi-slice firing sequence (a "habitual circuit"), it fuses those sparse kernels into a single contiguous micro-routine, bypassing scheduler dispatch overhead entirely.
5. **Graceful Degradation & Elastic Precision:**
   - Under thermal, RAM, or latency pressure, the Thalamus automatically raises firing thresholds $V_{\text{th}}$ and drops low-salience slices from `FP16`/`INT8` down to `INT4`/`Ternary ({-1, 0, +1})`—trading minor precision for guaranteed real-time responsiveness.
6. **Backward Compatibility by Construction:**
   - Existing transformer models (`.gguf`, `.safetensors`, `.nexus`, `.nxm`, `.nxu`) run seamlessly inside `nexus-engine` by wrapping their dense layers in **Dynamic Threshold & Predictive Coding Gates**—gaining immediate sparsity and Rubik's Cube concurrency without requiring retraining from scratch.

---

## 6. The `.nxn` (Nexus Neuro-Synaptic) Model File Format

To natively represent spiking thresholds, predictive coding predictors, cortical modality columns, myelinated reflex paths, and online plasticity states alongside existing `.nexus`, `.nxm`, and `.nxu` artifacts, `nexus-engine` introduces **`.nxn`**.

### 6.1 Relationship Across the Nexus Format Family

| Extension | Full Name | Primary Role in `nexus-engine` |
| :--- | :--- | :--- |
| **`.nexus`** | Nexus Base Architecture / Graph | Core model graph topology, layer definitions, and unified runtime configuration. |
| **`.nxm`** | Nexus Model Weights | Quantized/aligned stationary weight tensors optimized for zero-copy `mmap` and Rubik's Cube slicing. |
| **`.nxu`** | Nexus Update / Delta Patch | Incremental weight updates, fine-tune deltas, and adapter overlays. |
| **`.nxn`** | **Nexus Neuro-Synaptic Container** | **Full bio-inspired omnimodal bundle:** combines stationary `.nxm` weight slices, cortical modality maps, neuron firing thresholds ($V_{\text{th}}$), predictive coding weights, myelinated reflex tables, and persistent `.nxu`-compatible STDP plasticity memory. |

### 6.2 Binary Layout of `.nxn` (`64-Byte` Cache-Aligned Zero-Copy Header)

```text
+-----------------------------------------------------------------------------------+
| OFFSET   | SIZE    | FIELD NAME            | DESCRIPTION                          |
+-----------------------------------------------------------------------------------+
| 0x0000   | 8 B     | magic                 | ASCII "NXN\x01\x00\x00\x00\x00"       |
| 0x0008   | 8 B     | flags                 | Bitmask: Spiking | Predictive | STDP |
| 0x0010   | 16 B    | model_uuid            | Unique lineage ID (links .nxm/.nxu)  |
| 0x0020   | 8 B     | cortex_table_offset   | Ptr to Cortical Modality Map         |
| 0x0028   | 8 B     | threshold_offset      | Ptr to Per-Slice V_th & Decay β      |
| 0x0030   | 8 B     | predictor_offset      | Ptr to Predictive Coding Weights     |
| 0x0038   | 8 B     | myelin_table_offset   | Ptr to Compiled Reflex Arc Routes    |
| 0x0040   | 8 B     | plasticity_offset     | Ptr to Writable STDP Delta Arena     |
| 0x0048   | 8 B     | tensor_arena_offset   | 64-byte aligned Stationary Weights   |
| 0x0050   | 48 B    | reserved_padding      | Reserved for future hardware targets |
+-----------------------------------------------------------------------------------+
| SECTION 1: CORTICAL MODALITY MAP (Text, Vision, Audio, Video, Tool Column Slices) |
| SECTION 2: NEURO-DYNAMIC PARAMETERS (Membrane Thresholds V_th, Decay β, Top-K)    |
| SECTION 3: PREDICTIVE CODING MATRICES (Lightweight Top-Down P^(l) Predictors)     |
| SECTION 4: MYELINATED REFLEX CACHE (Pre-fused Fast-Path Slice Jump Tables)        |
| SECTION 5: ONLINE PLASTICITY ARENA (Memory-Mapped Read/Write Hebbian/STDP Deltas) |
| SECTION 6: STATIONARY WEIGHT ARENA (Zero-Copy Rubik's Cube Z × X Tensor Blocks)   |
+-----------------------------------------------------------------------------------+
```

### 6.3 Example `.nxn` Cortical Column Descriptor (Rust / C++ ABI)

```rust
#[repr(C, align(64))]
pub struct NxnCorticalColumn {
    pub column_id: u32,
    pub modality_mask: u32,        // Bitflags: TEXT=1, VISION=2, AUDIO=4, VIDEO=8, TOOL=16
    pub z_slice_range: [u16; 2],   // Layer block range in Rubik's Cube lattice
    pub x_slice_range: [u16; 2],   // Channel/Head subspace range
    pub firing_threshold: f32,     // Dynamic V_th (adapted by Thalamus under load)
    pub membrane_decay: f32,       // LIF decay constant β
    pub lateral_inhibit_k: u16,    // Top-K winner-take-all sparsity cap
    pub plasticity_enabled: u8,    // 1 = allows fast online STDP updates in Section 5
    pub myelinated_route_id: u32,  // Optional fast-path kernel ID (0 = standard routing)
}
```

---

## 7. Phased Implementation Roadmap for `nexus-engine`

To build this cleanly on top of the Rubik's Cube runtime without over-engineering or breaking existing `.nexus`/`.nxm`/`.nxu` support:

- [x] **Milestone 1: Threshold-Gated Sparse Execution (Retroactive Spiking on Existing Models)** *(Completed & measured via `NNS-0`–`NNS-3`, `NNS-6`–`NNS-7`, and `NNS-D1` in `docs/roadmap/NEURO-SYNAPTIC-PLAN.md`.)*
  - Add dynamic activation energy gating ($\|x\|_2 < \tau_{\text{fire}}$) and Top-$K$ lateral inhibition inside `nexus-engine`'s existing matrix/slice kernels so `.nxm` and `.nexus` models immediately skip low-salience computations.
- [x] **Milestone 2: Predictive Coding Delta Bus** *(Completed & measured via `NNS-1c` / `NNS-4` step-cache & residual surprise tracking in `docs/roadmap/NEURO-SYNAPTIC-PLAN.md`, `2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11`.)*
  - Implement residual surprise tracking ($\epsilon = X - \hat{X}$) between Rubik's Cube slice sweeps so unchanged context prefixes, static video frames, and silent audio chunks bypass deep layer execution.
- [x] **Milestone 3: Thalamic Omnimodal Router (`ThalamusMux`)** *(Completed for Text, Vision frames, and Audio streams via `NNS-1e` / `NNS-12` and duplex runs `2026-12-02_031536Z_runtime-nns-audio-real_9092b04`, `2026-12-02_031536Z_runtime-nns-frames-real_9092b04`, and `2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8`.)*
  - Build the unified event-driven sensory ingestion ring supporting Text, Vision patches, Audio frames, and Tool schemas, routing packets dynamically to active cortical slices.
- [x] **Milestone 4: `.nxn` Container Loader & Exporter** *(Superseded in part / delivered via `.nxm` v2.1 + `.nxn` sidecar profile loader in `NNS-0`/`NNS-2` and `NNS-9` elastic pools `2026-12-02_063600Z_runtime-nns-elastic-real_6895482`; remaining elastic & packaging polish tracked under `NNS-8`–`NNS-13` in `docs/roadmap/NEURO-SYNAPTIC-PLAN.md`.)*
  - Implement the zero-copy `mmap` parser/serializer for `.nxn` files, including a converter CLI (`nexus-convert --to-nxn`) that upgrades existing `.nxm` / `.safetensors` / `.gguf` weights by profiling activation thresholds and generating initial predictive coding weights.
- [x] **Milestone 5: Myelinated Reflex Compiler & Online STDP Plasticity** *(Core runtime plasticity & elastic routing delivered and verified in `2026-12-02_033630Z_runtime-nns-plasticity-real_a4a154f`–`2026-12-02_044000Z_runtime-nns_a4a154f` and PR #461; ongoing follow-up milestones tracked in `NNS-8`–`NNS-11` and `NNS-13` in `docs/roadmap/NEURO-SYNAPTIC-PLAN.md`.)*
  - Add runtime path profiling to fuse hot slice sequences into zero-hop reflex kernels, and enable memory-mapped read/write STDP plasticity buffers for instant session-level learning.