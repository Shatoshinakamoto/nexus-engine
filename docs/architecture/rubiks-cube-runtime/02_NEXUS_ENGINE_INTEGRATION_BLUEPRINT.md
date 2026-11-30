# 02: `nexus-engine` Integration Blueprint & Runtime Specification

## 1. Architectural Integration into `nexus-engine`

To implement the Rubik's Cube execution runtime inside `nexus-engine` without increasing resident memory overhead, the runtime is divided into four decoupled subsystems:

```
+-----------------------------------------------------------------------------+
|                           nexus-engine Control Plane                        |
|  [ Session Registry ]   [ Mid-Prompt Mailbox ]   [ Slice Topology Planner ] |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                        Rubik's Cube Slice Scheduler                         |
|   * Mode A: Deterministic Incremental Ring (Fixed Latency / Predictable)    |
|   * Mode B: Work-Stealing Completion Queue (Max Throughput / Early-Exit)    |
+--------------------------------------+--------------------------------------+
                                       |
                    +------------------+------------------+
                    |                                     |
                    v                                     v
+-----------------------------------+   +-------------------------------------+
|    Zero-Copy Weight Tensor Pool   |   |    Per-Session Isolated State       |
|  * Single mmap / VRAM allocation  |   |  * VirtualSessionContext[0..N-1]    |
|  * Stride descriptors (Z, X)      |   |  * Paged KV-Cache + Activation Buf  |
+-----------------------------------+   +-------------------------------------+
```

---

## 2. Zero-Copy Memory Budget Analysis

| Resource Component | Traditional $N$ Parallel Instances | `nexus-engine` Rubik's Cube ($N$ Virtual Models) | Delta / Savings |
| :--- | :--- | :--- | :--- |
| **Model Weights ($W$)** | $N 	imes 	ext{Size}(W)$ | $1 	imes 	ext{Size}(W)$ (Pinned Read-Only) | **$-(N-1) 	imes 	ext{Size}(W)$** |
| **Activation Scratchpad** | $N 	imes 	ext{PeakAct}(W)$ | $M_{	ext{active}} 	imes 	ext{SliceAct}(W_{z,x})$ | **Bounded by active slice width** |
| **KV Cache** | $N 	imes 	ext{KV}_{\max}$ | Paged per-session blocks (allocated on demand) | **Dynamic, zero fragmentation** |
| **Scheduler Overhead** | Process/Thread context switches | Lock-free ring pointer rotation (~ns) | **Near-zero overhead** |

---

## 3. Core Runtime Data Structures

```rust
// Conceptual Rust / C++ ABI layout for nexus-engine core
#[repr(C)]
pub struct WeightSliceDescriptor {
    pub z_layer_start: u16,
    pub z_layer_end: u16,
    pub x_head_offset: u16,
    pub x_head_count: u16,
    pub tensor_ptr: *const u8,      // Zero-copy pointer into resident model buffer
    pub stride_bytes: usize,
}

pub struct VirtualSessionContext {
    pub session_id: u64,
    pub current_z: u16,
    pub current_x: u16,
    pub token_cursor: u32,
    pub rope_position_offset: u32,  // Tracks true sequence position across mid-prompt edits
    pub kv_page_table: Vec<u32>,    // Isolated paged KV blocks
    pub activation_buf: TensorView, // Intermediate residual stream between Z blocks
    pub pending_injection: Option<PromptPatch>,
    pub state: SessionState,        // Ready | RunningSlice | Mutating | Completed
}
```

---

## 4. Scheduling Algorithms

### 4.1 Mode A: Deterministic Incremental Ordering (Slice Cycling)
* Best for uniform latency guarantees across $N$ active sessions (e.g., 4, 8, or 12 concurrent agents).
* At tick $T$, session $V_i$ advances along $(Z, X)$ according to:
  $$	ext{Slice}(V_i, T) = ig((T + i) mod N_Z,\; \lfloor (T + i) / N_Z floor mod N_Xig)$$
* Guarantees every session completes a full depth sweep in exactly $N_Z 	imes N_X$ ticks.

### 4.2 Mode B: Work-Stealing Free-Slice Reclamation
* Best for variable-length prompts where sessions finish early or pause on tool calls.
* When session $V_k$ emits `<EOS>` or yields at slice $(Z_a, X_b)$, it immediately releases its coordinate to the **Free Slice Queue**.
* The next queued prompt $V_{	ext{next}}$ binds to $(Z_a, X_b)$ on the very next clock cycle—starting at $Z_0$ if $(Z_a=0)$ or backfill-pipelining into the open compute lane without waiting for a global barrier.

---

## 5. RoPE-Safe Mid-Prompt Context Injection Protocol

Modifying a prompt mid-generation normally corrupts Rotary Position Embeddings (RoPE) and cached Key/Value projections. `nexus-engine` resolves this cleanly at Safe Mutation Windows:

1. **Pause at Slice Boundary:** Session $V_i$ finishes current $(Z, X)$ step; scheduler sets `state = SessionState::Mutating`.
2. **Delta Tokenization:** New injected context $\Delta P$ is tokenized into $k$ tokens.
3. **Positional Continuity:** Rather than re-encoding the entire history from token 0, $\Delta P$ is assigned contiguous RoPE indices $[	ext{cursor}, 	ext{cursor} + k - 1]$ and prefills through slices $(Z_0 \dots Z_{\max})$ in fast-path chunked mode.
4. **Resume:** `token_cursor` updates to $	ext{cursor} + k$, and $V_i$ re-enters the active Rubik's Cube rotation seamlessly.
