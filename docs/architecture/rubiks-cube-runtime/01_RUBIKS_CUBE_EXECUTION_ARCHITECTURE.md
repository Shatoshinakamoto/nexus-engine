# 01: Rubik's Cube Dynamic Tensor Slicing & Cyclic Execution Architecture

## 1. Theoretical Paradigm: From One-Shot Matrix Sweeps to 3D Tensor Lattices

Traditional LLM runtimes operate on a **monolithic one-shot execution model**: an entire parameter matrix $W \in \mathbb{R}^{d_{	ext{model}} 	imes d_{	ext{ffn}}}$ is swept sequentially per token or static batch, locking compute and memory bandwidth to a single prompt lifecycle until completion.

The **Rubik's Cube Execution Model** re-architects runtime execution into a **3-dimensional virtualized tensor lattice**:

1. **Depth Axis ($Z$ — Layer Blocks):** Transformer layers partitioned into contiguous execution stages $L_0, L_1, \dots, L_{k-1}$.
2. **Width Axis ($X$ — Head / FFN Subspace Slices):** Attention heads and MLP projections partitioned into orthogonal sub-slices $S_0, S_1, \dots, S_{m-1}$ without duplicating weights in RAM.
3. **Temporal / Session Axis ($Y$ — Cyclic Prompt Slots):** Concurrent virtual model instances $V_0, V_1, \dots, V_{n-1}$ interleaved across time steps, dynamically claiming free $(Z, X)$ sub-cubes as prior slices finish.

---

## 2. Mathematical Formulation & `einops` Slice Mechanics

Building directly on the standard attention decomposition (`q`, `K`, `V` across `batch, token, features`), a monolithic projection is refactored into indexed slice views over a single resident memory tensor.

### 2.1 Standard One-Shot Attention vs. Sliced Cyclic Attention

In standard execution:
```python
# Monolithic One-Shot Attention (Full Tensor Lock)
# q: (batch, tokens, d_model), K: (batch, seq_len, d_model), V: (batch, seq_len, d_v)
scores = einops.einsum(q, K, 'b t d, b s d -> b t s') / math.sqrt(d_model)
weights = softmax(scores, dim=-1)
out = einops.einsum(weights, V, 'b t s, b s v -> b t v')
```

In **Rubik's Cube Sliced Execution**, the resident weight matrices $W_Q, W_K, W_V$ remain pinned once in RAM/VRAM, while virtual sessions $v \in \{0 \dots N-1\}$ bind to non-overlapping slice coordinates $(z, x)$ via zero-copy stride views:

```python
# Rubik's Cube Sub-Cube View (Zero-Copy Stride Indexing)
# W_qkv partitioned logically into (num_z_blocks, num_x_slices, d_slice, d_model)
# Session v at cycle t occupies coordinate (z_t, x_t)
q_slice = einops.einsum(
    x_session[v], 
    W_q_view[z_t, x_t], 
    'b t d_in, d_slice d_in -> b t d_slice'
)
scores_slice = einops.einsum(
    q_slice, 
    K_cache[v, z_t, x_t], 
    'b t d_slice, b s d_slice -> b t s'
) / math.sqrt(d_slice)
```

---

## 3. Execution Flow Diagrams

### 3.1 Traditional One-Shot Execution vs. Rubik's Cube Cyclic Sweep

```
TRADITIONAL ONE-SHOT EXECUTION (Serial Bottleneck)
===========================================================================
Time --->
[ Prompt A: Full Model Sweep (L0..L32, All Heads) ] ---> [ Prompt B: Blocked ]
Memory: 100% Weights Active for Prompt A | Prompt B waits in queue


RUBIK'S CUBE CYCLIC EXECUTION (4 Virtual Models / 1 Resident Weight Pool)
===========================================================================
Cycle  | Slice (Z0, X0)   | Slice (Z0, X1)   | Slice (Z1, X0)   | Slice (Z1, X1)
-------+------------------+------------------+------------------+------------------
T0     | Session V0 (Tok1)| Session V1 (Tok1)| [Idle / Warmup]  | [Idle / Warmup]
T1     | Session V2 (Tok1)| Session V3 (Tok1)| Session V0 (Tok1)| Session V1 (Tok1)
T2     | Session V0 (Tok2)| Session V1 (Tok2)| Session V2 (Tok1)| Session V3 (Tok1)
T3     | Session V2 (Tok2)| [V3 Done -> V4]  | Session V0 (Tok2)| Session V1 (Tok2)
```

### 3.2 Dynamic Slot Reclamation & Incremental Ordering Ring

```
       +-------------------------------------------------------+
       |          RESIDENT MODEL WEIGHTS (1x RAM/VRAM)         |
       |   [ Block Z0: X0 | X1 ]     [ Block Z1: X0 | X1 ]     |
       +-----------^------^------------------^------^----------+
                   |      |                  |      |
        Zero-Copy  |      |   Zero-Copy      |      |
        Strides    |      |   Strides        |      |
                   |      |                  |      |
       +-----------+------+------------------+------+----------+
       |              CYCLIC SLICE SCHEDULER RING              |
       |                                                       |
       |   (Slot 0: V0) ---> (Slot 1: V1) ---> (Slot 2: V2)    |
       |        ^                                   |          |
       |        |       [Early Exit / Finish]       |          |
       |        +--- (Slot 3: V3 -> Reclaimed V4) <-+          |
       +-------------------------------------------------------+
```

---

## 4. Safe Mutation Windows (Mid-Prompt Injection & Context Updates)

Because each virtual session $V_i$ executes across discrete $(Z, X)$ slice boundaries rather than an atomic monolithic forward pass, `nexus-engine` exposes **Safe Mutation Windows** between slice transitions:

1. **Inter-Cycle Boundary ($T_k ightarrow T_{k+1}$):** After session $V_i$ completes slice $(Z_m, X_n)$ and writes its intermediate activation tensor to its isolated session scratchpad, the scheduler checks the session's **Control Plane Mailbox**.
2. **Mid-Prompt Steering / Context Append:** New tokens, system directives, or KV-cache invalidations are appended directly to $V_i$'s isolated KV ring buffer before $V_i$ rotates into its next $(Z, X)$ coordinate—requiring zero teardown or restart of sibling sessions $V_{j 
eq i}$.
