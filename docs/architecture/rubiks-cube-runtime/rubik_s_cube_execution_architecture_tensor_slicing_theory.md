# Architecture Specification: The Rubik's Cube Runtime & Dynamic Tensor Slicing Engine

**Target Runtime:** `nexus-engine`  
**Architectural Paradigm:** Zero-Copy Weight-Stationary Cyclic Tensor Slicing (WSTS)  
**Document Version:** 1.0.0  

---

## 1. Executive Summary & Theoretical Foundation

### 1.1 The Bottleneck of Traditional One-Shot Execution
In standard Large Language Model (LLM) inference runtimes, execution follows a **monolithic, one-shot forward pass** model. When a prompt arrives:
1. The entire model weight matrix $W \in \mathbb{R}^{d_{\text{out}} \times d_{\text{in}}}$ is locked into the execution pipeline for a single sequence (or static micro-batch).
2. Memory bandwidth—specifically moving weights from High Bandwidth Memory (HBM) or System RAM into SRAM/L1/L2 cache—becomes the primary bottleneck (the **Memory Wall**), leaving compute units (ALUs/Tensor Cores) underutilized during autoregressive decoding.
3. Handling $N$ concurrent interactive sessions requires either:
   - **Duplicating model instances** ($N \times \text{RAM/VRAM}$ cost), or
   - **Static/Continuous Batching**, which forces synchronous lock-step execution across all requests in a batch, preventing mid-generation prompt mutation, real-time context injection, or asymmetric layer-wise scheduling.

### 1.2 The "Rubik's Cube" Runtime Paradigm
Instead of treating a loaded model as a monolithic block executed sequentially from Layer $0 \to L$ for a single prompt, the **Rubik's Cube Execution Model** treats the loaded model weights in RAM/VRAM as a **3-Dimensional Stationary Tensor Lattice** partitioned into logical, addressable slices along orthogonal axes:

- **Axis X (Depth / Layer Blocks):** Partitioning the transformer stack $L$ into $S_L$ contiguous layer stages (e.g., Layers $0..7$, $8..15$, $16..23$, $24..31$).
- **Axis Y (Width / Head & Channel Subspaces):** Partitioning attention heads $H$ and Feed-Forward Network (FFN) intermediate dimensions $d_{\text{ff}}$ into $S_W$ orthogonal slice lanes.
- **Axis Z (Temporal / Session Context Ring):** Partitioning active prompt states (KV-Caches, residual streams, and execution cursors) into $S_T$ independent execution slots.

Just like rotating the faces of a Rubik's Cube aligns different colored tiles without adding or removing plastic blocks, the runtime **rotates active prompt contexts through stationary weight slices**. A single loaded model instance ($1\times$ memory footprint) dynamically virtualizes into **$4, 8, 12,$ or $K$ concurrent virtual models** by sweeping multiple prompts through staggered slices simultaneously and recycling completed slice segments immediately upon step completion.

---

## 2. Mathematical Formulation of Tensor Slicing

Referring to standard scaled dot-product attention (as seen in `einops` formulations):

$$\text{Attention}(Q, K, V) = \text{softmax}\left(\frac{Q K^T}{\sqrt{d_k}}\right) V$$

In a standard batched tensor layout, activations have shape `[batch, token, features]`, where `batch` is rigidly coupled across all layers.

### 2.1 Sub-Tensor Decomposition
In the Rubik's Cube runtime, the stationary weight matrices $W_Q, W_K, W_V, W_O$ and $W_{\text{up}}, W_{\text{gate}}, W_{\text{down}}$ reside pinned in memory. Rather than allocating new weight buffers, each virtual session $p_i$ is assigned a **Slice Descriptor Vector** $\Sigma_i$:

$$\Sigma_i = \langle \ell_{\text{cursor}}, \; [h_{\text{start}} : h_{\text{end}}], \; \mathcal{K}_i, \; \tau_{\text{phase}} \rangle$$

Where:
- $\ell_{\text{cursor}} \in [0, L-1]$ is the current transformer layer block occupied by prompt $p_i$.
- $[h_{\text{start}} : h_{\text{end}}]$ defines the active head/channel slice slice-window (for **Width-Sliced Sub-Model Mode**) or full width $[0 : H]$ (for **Depth-Pipelined Ring Mode**).
- $\mathcal{K}_i$ is a pointer to the isolated, non-contiguous Paged KV-Cache arena belonging strictly to session $p_i$.
- $\tau_{\text{phase}} \in \{\text{PREFILL}, \text{DECODE}, \text{MUTATE}, \text{YIELD}\}$ tracks the micro-execution state.

### 2.2 Einstein Summation Over Dynamic Slices
Using `einops` notation, traditional multi-prompt attention computes:
```python
# Traditional Coupled Batch: All prompts must be at the exact same layer & token step
scores = einsum(Q, K, 'batch q_len heads d_head, batch kv_len heads d_head -> batch heads q_len kv_len')
```

In the **Rubik's Cube Sliced Execution**, each slice lane $s \in \{1 \dots K\}$ operates on an independent residual tensor $X^{(s)} \in \mathbb{R}^{1 \times t_s \times d_{\text{model}}}$ bound to layer slice $W^{(\ell_s)}$:
```python
# Rubik's Cube Decoupled Slice Execution:
# Slice s executes Layer l_s while Slice s+1 concurrently executes Layer l_{s+1}
scores_s = einsum(
    Q_s, K_cache[session_id], 
    'q_len slice_heads d_head, kv_len slice_heads d_head -> slice_heads q_len kv_len'
)
```

Because $W^{(\ell_s)}$ is already resident in memory, zero weight duplication occurs. When Prompt A finishes Layer Block 0, it rotates into Layer Block 1, immediately freeing Layer Block 0 for Prompt B (or a newly injected mid-prompt context update).

---

## 3. Architectural Diagrams

### 3.1 The 3D Rubik's Cube Tensor Lattice (Conceptual Model)

```
                    AXIS Z: Active Virtual Sessions (Prompts P0 .. P7)
                   /                                                /
                  /   [ P3 ]  [ P3 ]  [ P3 ]  [ P3 ]               /
                 /   [ P2 ]  [ P2 ]  [ P2 ]  [ P2 ]               /
                /   [ P1 ]  [ P1 ]  [ P1 ]  [ P1 ]               /
               +-----------------------------------+            /
              /   [ P0 ]  [ P0 ]  [ P0 ]  [ P0 ]  /|           /
             +-----------------------------------+ |          /
             |  Slice 0 | Slice 1 | Slice 2 | Sl.3| |         /
  AXIS X:    | (L0-L7)  | (L8-15) | (L16-23)|24-31| |        /
  Layer      +----------+---------+---------+-----+ +       /
  Blocks     |  Head    |  Head   |  Head   | Head| |      /
  (Depth)    |  Grp A   |  Grp B  |  Grp C  | GrpD| |     /
             +----------+---------+---------+-----+ +    /
             |  FFN     |  FFN    |  FFN    | FFN | |   /
             |  Part 0  |  Part 1 |  Part 2 | Pt 3| |  /
             +----------+---------+---------+-----+ + /
             |<------- AXIS Y: Channel/Head Slices ->|/

  STATIONARY MEMORY: Weights remain pinned in RAM/VRAM.
  DYNAMIC ROTATION:  Prompt Activation States (X_i) shift across slices per tick.
```

### 3.2 Full-Sweep Cyclic Ring Execution vs. Traditional One-Shot Execution

```
TRADITIONAL ONE-SHOT EXECUTION (Sequential / Monolithic Lock):
Time ──►
[ Prompt 1: L0 ──► L1 ──► L2 ──► L3 (Token 1) ] ──► [ Prompt 1: L0 ──► L1 ──► L2 ──► L3 (Token 2) ]
                                                        (Prompt 2, 3, 4 blocked waiting for model)

RUBIK'S CUBE CYCLIC SLICE EXECUTION (4 Virtual Models on 1 Loaded Weight Set):
Time (Clock Ticks) ──►
           Tick 0        Tick 1        Tick 2        Tick 3        Tick 4        Tick 5
         +-----------+ +-----------+ +-----------+ +-----------+ +-----------+ +-----------+
Slice 0  | Prompt P0 | | Prompt P1 | | Prompt P2 | | Prompt P3 | | P0 (Tok2) | | P1 (Tok2) |
(L0-L7)  |  (Tok 1)  | |  (Tok 1)  | |  (Tok 1)  | |  (Tok 1)  | | [Updated] | |  (Tok 2)  |
         +-----------+ +-----------+ +-----------+ +-----------+ +-----------+ +-----------+
Slice 1  |   IDLE    | | Prompt P0 | | Prompt P1 | | Prompt P2 | | Prompt P3 | | P0 (Tok2) |
(L8-L15) |  (Warmup) | |  (Tok 1)  | |  (Tok 1)  | |  (Tok 1)  | |  (Tok 1)  | | [Updated] |
         +-----------+ +-----------+ +-----------+ +-----------+ +-----------+ +-----------+
Slice 2  |   IDLE    | |   IDLE    | | Prompt P0 | | Prompt P1 | | Prompt P2 | | Prompt P3 |
(L16-23) |           | |           | |  (Tok 1)  | |  (Tok 1)  | |  (Tok 1)  | |  (Tok 1)  |
         +-----------+ +-----------+ +-----------+ +-----------+ +-----------+ +-----------+
Slice 3  |   IDLE    | |   IDLE    | |   IDLE    | | Prompt P0 | | Prompt P1 | | Prompt P2 |
(L24-31) |           | |           | |           | |  (Tok 1)  | |  (Tok 1)  | |  (Tok 1)  |
         +-----------+ +-----------+ +-----------+ +-----------+ +-----------+ +-----------+
```

### 3.3 Dynamic Slice Reclamation (Out-of-Order Completion & Opportunistic Scheduling)

When Prompt $P_1$ finishes early (e.g., hits `<|endoftext|>` or yields for user input) at Tick 3, Slice 2 is immediately reclaimed without stalling $P_0, P_2,$ or $P_3$:

```
[Slice 2 Completed by P1] ──► [Slice Arbiter Frees Slot 2]
                                      │
                    ┌─────────────────┴─────────────────┐
                    ▼                                   ▼
      (Case A: Queued Prompt P4)          (Case B: Mid-Prompt Context Injection)
      P4 enters Slice 0 on next           P0 injects new user context tokens into
      incremental cycle tick.             its KV-ring before its next Slice 0 sweep.
```

---

## 4. Execution Modes of the Rubik's Cube Scheduler

To support scaling from **4 to 8 to 12+ virtual models** on constrained hardware without increasing RAM/VRAM footprint, the scheduler supports three distinct slicing topologies:

### Mode A: Incremental Depth-Ring Cycling (Pipeline Rotation)
- **Mechanism:** The model's $L$ layers are divided into $N$ equal depth slices (e.g., a 32-layer model split into 8 slices of 4 layers each).
- **Concurrency:** Up to $8$ independent prompts execute simultaneously, one inside each 4-layer slice.
- **Memory Cost:** $1\times$ Model Weights + $8\times$ lightweight activation buffers ($d_{\text{model}} \times \text{seq\_len}$, typically `< 2 MB` per slice).
- **Best For:** High-throughput multi-session execution where full model expressivity (all attention heads) is required for every prompt.

### Mode B: Orthogonal Width-Subspace Slicing (Tensor-Parallel Virtualization)
- **Mechanism:** Within a single layer block, the $H$ attention heads and FFN channels are sliced across $M$ virtual lanes (e.g., 32 heads partitioned into 4 lanes of 8 heads each, or dynamic Mixture-of-Depths/Width routing).
- **Concurrency:** $M$ lightweight "draft/fast-reaction" virtual models run concurrently through the exact same layer weights using masked `einops` projections.
- **Best For:** Ultra-low-latency speculative drafting, background context summarization, or intent classification running alongside a primary full-width session.

### Mode C: Hybrid 3D Rubik's Matrix ($S_{\text{depth}} \times S_{\text{width}}$)
- **Mechanism:** Combines **4 Depth Slices** $\times$ **3 Width Subspaces** = **12 Virtual Execution Slots** operating concurrently over a single loaded model weight graph.
- **Dynamic Promotion:** A session can start in a narrow Width Subspace (1/3 width) for rapid background context ingestion and dynamically expand to full width ($3/3$ width) when generating final user-facing tokens.

---

## 5. Mid-Prompt Context Injection & Session Mutability

Traditional one-shot execution cannot alter a prompt once decoding starts without aborting the request, discarding the sequence state, and re-running a full prefill pass.

In the **Rubik's Cube Runtime**, because every prompt executes in **discrete incremental slice sweeps** (returning to the **Slice Ring Barrier** after completing its assigned slice), each session has a deterministic **Safe Mutation Window (SMW)** between slice transitions:

```
┌───────────────────────────────────────────────────────────────────────────┐
│                    SESSION LIFECYCLE & SAFE MUTATION WINDOW               │
└───────────────────────────────────────────────────────────────────────────┘

  [Slice N-1 Output] ──► ( RING BARRIER / YIELD POINT ) ──► [Slice 0 Entry]
                                      │
                        ┌─────────────┴─────────────┐
                        │  Is Mutation Flag Set?    │
                        └─────────────┬─────────────┘
                           NO         │        YES
                   ┌──────────────────┴──────────────────┐
                   ▼                                     ▼
        Continue Autoregressive              1. Pause Decode Cursor
        Token Generation                     2. Append Delta Tokens ΔT to KV Arena
        (Advance Slice Cursor)               3. Switch Phase -> PREFILL_DELTA
                                             4. Sweep ΔT through Slices 0..N-1
                                             5. Resume Decode with Updated Context!
```

### Key Capabilities Unlocked:
1. **Live Steering / Mid-Prompt Interruption:** A user or external agent can inject new instructions while the model is mid-sentence. On the very next slice boundary, the session absorbs the new tokens into its Paged KV-Cache and alters its trajectory seamlessly.
2. **Streaming Tool/Sensor Fusion:** External API outputs, RAG chunks, or live telemetry can be appended to a session's KV-ring asynchronously while other sessions continue cycling through the weight slices.
3. **Per-Session Virtual Identity:** Each slice context carries its own LoRA adapter pointer, system prompt KV prefix, temperature/sampling state, and execution priority weight—making one physical model behave as **12 distinct stateful agents**.