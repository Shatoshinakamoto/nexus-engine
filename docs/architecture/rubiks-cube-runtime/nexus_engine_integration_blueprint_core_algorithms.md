# Engineering Blueprint: Implementing Rubik's Cube Cyclic Slicing in `nexus-engine`

**Target Codebase:** `Shatoshinakamoto/nexus-engine`  
**Component Scope:** Runtime Scheduler, Memory Arena, Tensor Graph Executor, Session Multiplexer  

---

## 1. Architectural Mapping to `nexus-engine`

To integrate the Rubik's Cube execution model into `nexus-engine` without breaking existing single-shot model loaders or increasing baseline RAM/VRAM consumption, the runtime is refactored into four decoupled subsystems:

1. **Stationary Weight Registry (`WeightLattice`):** Memory-maps (`mmap`) or pins model tensors in host RAM / device VRAM as immutable read-only views partitioned into addressable `LayerSlice` descriptors.
2. **Per-Session Activation & KV Arena (`SessionCubeArena`):** Allocates fixed-size paged memory blocks for each virtual session ($P_0 \dots P_{K-1}$), strictly isolating hidden states (`residual_stream`) and Key-Value caches.
3. **Rubik's Cube Cyclic Scheduler (`CubeScheduler`):** A lock-free ring-buffer state machine that advances sessions across `LayerSlice` stages, handles out-of-order slice reclamation, and enforces **Incremental Ordering Slice Cycling**.
4. **Mid-Prompt Context Injector (`DeltaContextBus`):** An asynchronous ingestion queue allowing external callers or agent loops to push new tokens into an active session's KV-ring between slice ticks.

---

## 2. System Flow & Component Interaction Diagram

```
====================================================================================
                        NEXUS-ENGINE RUBIK'S CUBE RUNTIME
====================================================================================

  [External Clients / Agent Sessions]
     │  (Session 0..11: Prompts, Mid-Prompt Updates, Control Signals)
     ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│  1. DELTA CONTEXT BUS & SESSION MULTIPLEXER                                      │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐       ┌──────────────┐       │
│  │ Session S_0  │ │ Session S_1  │ │ Session S_2  │  ...  │ Session S_11 │       │
│  │ [KV-PageTbl] │ │ [KV-PageTbl] │ │ [KV-PageTbl] │       │ [KV-PageTbl] │       │
│  │ [DeltaQueue] │ │ [DeltaQueue] │ │ [DeltaQueue] │       │ [DeltaQueue] │       │
│  └──────┬───────┘ └──────┬───────┘ └──────┬───────┘       └──────┬───────┘       │
└─────────┼────────────────┼────────────────┼──────────────────────┼───────────────┘
          │                │                │                      │
          └────────────────┴────────────────┼──────────────────────┘
                                            ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│  2. RUBIK'S CUBE CYCLIC SCHEDULER (Ring Arbiter & Slice Dispatcher)              │
│                                                                                  │
│   [Ready Ring] ──► (Slot Assignment & Incremental Ordering) ──► [Dispatch Matrix] │
│        ▲                                                                │        │
│        │            ┌───────────────────────────────────────────────────┘        │
│        │            ▼                                                            │
│        │   ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐         │
│        │   │ Lane 0: Slice 0 │  │ Lane 1: Slice 1 │  │ Lane 2: Slice 2 │  ...    │
│        │   │ Bound: S_0      │  │ Bound: S_3      │  │ Bound: S_7      │         │
│        │   └────────┬────────┘  └────────┬────────┘  └────────┬────────┘         │
│        │            │                    │                    │                  │
│        └────────────┴────────────────────┴────────────────────┘                  │
│                     (Slice Done -> Free Slot & Rotate Cursor)                    │
└──────────────────────────────────────────┼───────────────────────────────────────┘
                                           │ Zero-Copy Tensor View Pointers
                                           ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│  3. STATIONARY WEIGHT LATTICE (Read-Only Pinned RAM / VRAM)                      │
│                                                                                  │
│  ┌──────────────────────┐ ┌──────────────────────┐ ┌──────────────────────┐      │
│  │   Weight Slice 0     │ │   Weight Slice 1     │ │   Weight Slice 2     │      │
│  │   Layers [0 .. 7]    │ │   Layers [8 .. 15]   │ │   Layers [16 .. 23]  │ ...  │
│  │  (QKV, O, Gate/Up/Dn)│ │  (QKV, O, Gate/Up/Dn)│ │  (QKV, O, Gate/Up/Dn)│      │
│  └──────────────────────┘ └──────────────────────┘ └──────────────────────┘      │
└──────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Core Data Structures & Memory Layout

### 3.1 Zero-Copy Memory Budget Analysis
Why does running 8 or 12 virtual models NOT multiply RAM/VRAM usage by $8\times$ or $12\times$?

| Memory Component | Traditional $N$-Instance Runtime | Rubik's Cube Runtime ($N$ Virtual Models) | Scaling Factor |
| :--- | :--- | :--- | :--- |
| **Model Weights ($W$)** | $N \times \text{Size}(W)$ | $1 \times \text{Size}(W)$ (Pinned Read-Only) | **$O(1)$ Constant** |
| **Scratchpad / Workspace** | $N \times \text{PeakWorkspace}$ | $S_{\text{lanes}} \times \text{SliceWorkspace}$ | **$O(1)$ Bounded** |
| **Activation Residual ($X$)** | $N \times L \times d_{\text{model}}$ | $N \times 1 \times d_{\text{model}}$ (Single active layer state) | **$O(N)$ Tiny (~KB)** |
| **KV-Cache ($\mathcal{K}, \mathcal{V}$)** | Pre-allocated max context $\times N$ | Dynamically Paged 16-token blocks | **$O(\sum \text{tokens})$** |

### 3.2 Core Runtime Structures (Pseudocode / Rust-C++ Style)

```rust
/// Represents a stationary partition of the loaded model weights.
pub struct WeightSlice {
    pub slice_id: usize,
    pub layer_start: usize,
    pub layer_end: usize,
    pub head_range: Range<usize>,       // Supports full-width or sub-head slicing
    pub weight_views: Vec<TensorView>,  // Zero-copy pointers into mmap/VRAM weights
}

/// Execution state for a single virtualized prompt session.
pub enum SessionPhase {
    PrefillInitial,     // Processing initial prompt tokens
    PrefillDelta,       // Ingesting mid-prompt context update
    AutoregressiveStep, // Generating 1 token through the slice ring
    Yielded,            // Waiting on external tool/user input (holds 0 compute lanes)
    Completed,          // Finished; eligible for immediate slot reclamation
}

/// The "Tile" that rotates through the Rubik's Cube runtime.
pub struct VirtualSessionContext {
    pub session_id: u64,
    pub phase: SessionPhase,
    pub current_slice_idx: usize,       // Current position in [0 .. num_slices - 1]
    pub token_cursor: usize,            // Total tokens committed to KV cache
    pub residual_buffer: TensorBuffer,  // [1, seq_chunk, d_model] activation state
    pub kv_page_table: PagedKVTable,    // Isolated KV cache pages for this session
    pub delta_inbox: VecDeque<TokenId>, // Mid-prompt injected tokens waiting for SMW
    pub priority_weight: u8,            // Dynamic scheduling priority
}
```

---

## 4. Detailed Scheduling Algorithms

### 4.1 Incremental Ordering Slice Cycling (Deterministic Sweep)
In **Incremental Ordering Mode**, slices are arranged in a strict topological ring $S_0 \to S_1 \to \dots \to S_{M-1} \to \text{Sampler}$.

1. **Initialization:** Suppose $M = 4$ slices and 4 prompts ($P_0, P_1, P_2, P_3$) are active.
2. **Staggered Injection:**
   - Tick 0: $P_0$ enters $S_0$.
   - Tick 1: $P_0$ rotates to $S_1$; $P_1$ enters $S_0$.
   - Tick 2: $P_0 \to S_2$, $P_1 \to S_1$, $P_2 \to S_0$.
   - Tick 3: $P_0 \to S_3$, $P_1 \to S_2$, $P_2 \to S_1$, $P_3 \to S_0$. (100% slice saturation achieved).
3. **Full Sweep Completion:** At the end of Tick 3, $P_0$ exits $S_3$, runs the LM-Head logits projection, samples token $t_1$, appends $t_1$ to its `residual_buffer`, and rotates back to $S_0$ on Tick 4.

### 4.2 Dynamic Out-of-Order Slice Reclamation (Work-Stealing Arbiter)
Because different prompts may have different sequence lengths (varying KV-cache attention durations) or variable width-slice allocations, Slice $S_2$ may finish before Slice $S_1$. Instead of forcing a global barrier lock across all slices:

```python
class CubeArbiter:
    def on_slice_complete(self, lane_id: int, session: VirtualSessionContext):
        # 1. Check if session completed the final slice of the model
        if session.current_slice_idx == self.num_slices - 1:
            next_token = self.sample_logits(session)
            session.commit_token(next_token)

            # Check for mid-prompt context updates at Safe Mutation Window
            if not session.delta_inbox.empty():
                session.phase = SessionPhase.PrefillDelta
                session.load_delta_tokens_into_residual()

            if self.is_stop_condition(session, next_token):
                session.phase = SessionPhase.Completed
                self.reclaim_session_slot(session)
            else:
                session.current_slice_idx = 0
                self.ready_queues[0].push(session)
        else:
            # 2. Advance session cursor to the next slice stage
            session.current_slice_idx += 1
            self.ready_queues[session.current_slice_idx].push(session)

        # 3. Immediately dispatch next available session onto the freed lane
        next_session = self.ready_queues[lane_id].pop_highest_priority()
        if next_session:
            self.dispatch_async(lane_id, next_session)
```

### 4.3 Cache-Locality Optimization (Grouped Slice Sweeps)
On CPU or GPU architectures where L2/L3 cache thrashing occurs if weights cycle too rapidly, the scheduler supports **Micro-Sweep Batching**:
- Instead of rotating weights after 1 prompt passes through Slice $S_k$, Slice $S_k$ stays hot in cache and processes $B_{\text{micro}}$ queued prompts (e.g., $P_0, P_1, P_2$) sequentially through $S_k$ before advancing all three to $S_{k+1}$.
- This amortizes weight-fetch latency across $B_{\text{micro}}$ sessions while preserving independent per-session KV caches and mid-prompt mutability.

---

## 5. Mid-Prompt Context Update Protocol (Step-by-Step)

When a user or background system sends an update `inject_context(session_id, new_tokens)` while `session_id` is actively executing:

```
Time ───────────────────────────────────────────────────────────────────────────►

Session P0:  [Slice 1] ──► [Slice 2] ──► [Slice 3] ──► [SMW Barrier] ──► [Slice 0]
                                              ▲              │
External API: ── inject("Wait, use JSON") ────┘              ▼
                                                  1. Tokens tokenized into ΔT
                                                  2. ΔT placed in P0.delta_inbox
                                                  3. At SMW, P0 pauses generation
                                                  4. ΔT swept through S0..S3 as
                                                     a mini-prefill chunk
                                                  5. KV-Cache updated in-place
                                                  6. Generation resumes with JSON!
```

### Handling Positional Embeddings (RoPE) During Mid-Prompt Injection
- Each `VirtualSessionContext` maintains a monotonic `rope_offset` counter.
- When delta tokens $\Delta T$ of length $m$ are injected at `token_cursor` $= c$, Rotary Position Embeddings (RoPE) are computed strictly for positions $[c, c + m - 1]$.
- Subsequent generated tokens automatically continue at position $c + m$, maintaining 100% mathematical consistency with standard causal attention masking without recomputing prior KV states.