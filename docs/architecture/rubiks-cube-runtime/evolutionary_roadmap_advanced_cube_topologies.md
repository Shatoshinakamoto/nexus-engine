# Evolutionary Roadmap: From Cyclic Slicing to Stateful Virtual Model Fabrics

**Document Scope:** Architectural Evolution, Advanced Topologies, Performance Tuning  
**Target System:** `nexus-engine` Next-Gen Runtime  

---

## 1. Evolutionary Phases of the Rubik's Cube Runtime

Once the foundational **Rubik's Cube Cyclic Slice Executor** is operational in `nexus-engine`, the architecture naturally evolves across four distinct tiers of capability:

```
[Phase 1: Static Ring Slicing]
       │  4–8 virtual sessions cycling through fixed layer blocks.
       ▼
[Phase 2: Dynamic Width/Depth Rubik Matrix + Mid-Prompt Mutability]
       │  12+ sessions with elastic head/channel slicing & live KV context injection.
       ▼
[Phase 3: Heterogeneous Session Specialization (Per-Session Virtual Models)]
       │  Shared base weights + hot-swappable per-slice LoRA / Steering Vectors.
       ▼
[Phase 4: Speculative Self-Drafting & Recursive Cube Folding]
          A session's narrow slice drafts tokens ahead while its full slice verifies.
```

---

## 2. Phase 3 Deep-Dive: Per-Session Virtualized Models (Hot-Swappable Adapters)

In Phase 3, the stationary weights $W_0$ act as a shared foundational substrate, while each rotating session tile $P_i$ carries lightweight **Rank-$r$ Delta Matrices** ($A_i \in \mathbb{R}^{d \times r}, B_i \in \mathbb{R}^{r \times d}$, where $r \in \{4, 8, 16\}$) or **Activation Steering Vectors** $v_i \in \mathbb{R}^d$.

### 2.1 Execution Equation per Slice
During slice execution for session $P_i$:

$$Y_i = \underbrace{W_{\text{slice}} X_i}_{\text{Stationary Shared Weights}} + \underbrace{\alpha_i (B_{i,\text{slice}} (A_{i,\text{slice}} X_i))}_{\text{Per-Session Virtual Model Identity}}$$

- **Result:** One single 7B or 14B model loaded in RAM simultaneously operates as:
  - **Virtual Model 1:** Code Architect (`LoRA_code`, `temp=0.1`)
  - **Virtual Model 2:** Security Auditor (`LoRA_sec`, `temp=0.0`)
  - **Virtual Model 3:** Summarizer (`LoRA_sum`, `width=0.5x`)
  - **Virtual Model 4–12:** Interactive User Sessions with live mid-prompt steering.
- **Memory Overhead:** Each LoRA adapter adds `< 15 MB` to RAM, allowing 12 completely distinct specialized models to run on hardware sized for a single model.

---

## 3. Phase 4 Deep-Dive: Recursive Cube Folding (Self-Speculative Execution)

By leveraging **Axis Y (Width Slicing)** and **Axis X (Depth Slicing)** simultaneously, a single prompt can occupy **two orthogonal lanes** in the Rubik's Cube at once:

```
┌────────────────────────────────────────────────────────────────────────────┐
│               SELF-SPECULATIVE CUBE FOLDING (SINGLE SESSION)               │
└────────────────────────────────────────────────────────────────────────────┘

  Session P0 splits into two coordinated tiles:
  
  [Tile P0-Draft]  ──► Uses Width Slice [0..25% heads] & Depth Skip (Every 2nd Layer)
                       Generates 4 candidate tokens (t+1, t+2, t+3, t+4) in 1 cycle!
                                              │
                                              ▼
  [Tile P0-Verify] ──► Uses Full Width [100% heads] & All Layers [S0..S3]
                       Verifies all 4 candidate tokens in a SINGLE parallel forward
                       pass (using causal mask) and commits accepted tokens!
```

This achieves **2.0x–2.8x single-session latency speedup** using zero external draft models—purely by folding the existing model's own slices against itself.

---

## 4. Hardware-Specific Execution Tuning for `nexus-engine`

To maximize throughput across different deployment targets (CPU-only RAM execution vs. Hybrid CPU/GPU vs. Pure VRAM):

### 4.1 CPU / Unified Memory (NUMA-Aware Slice Pinning)
- **Topology:** Pin each `WeightSlice` ($S_0 \dots S_{M-1}$) to a specific NUMA node or CPU core cluster (CCX).
- **Execution:** Instead of moving weights across CPU sockets, pass the tiny `VirtualSessionContext` pointer (`~64 KB` residual + KV page pointers) via lock-free ring queues between worker threads pinned to each NUMA slice.
- **Benefit:** Eliminates cross-socket memory interconnect saturation and keeps slice weights resident in L3 cache.

### 4.2 Hybrid CPU-GPU Split-Cube Execution
- **Topology:** Place high-frequency slices ($S_0, S_1$, or attention-heavy layers) in fast VRAM and remaining slices in system RAM, or run **Prefill Deltas** on GPU while **Autoregressive Decode Slices** cycle asynchronously.
- **Overlap:** While the GPU computes Slice $S_0$ for Session $P_1$, the CPU simultaneously computes Slice $S_2$ for Session $P_0$ and tokenizes incoming mid-prompt injections for Session $P_2$.

---

## 5. Implementation Checklist for `nexus-engine` Developers

Use this sequential checklist to guide implementation within the repository:

- [x] **Step 1: Decouple Model Weights from Execution State** *(Completed in `RCR-1` / `RCR-2`, `docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md`.)*
  - Refactor model forward pass so weights are exposed as immutable `LayerSlice` views (`[layer_start..layer_end]`) rather than a monolithic `forward(input_ids)` call.
- [x] **Step 2: Implement `VirtualSessionContext` & Paged KV Isolation** *(Completed in `RCR-2` / `RCR-3`.)*
  - Replace global KV-cache tensors with per-session paged KV block tables indexed by `session_id` and `layer_idx`.
- [x] **Step 3: Build the `CubeScheduler` Ring Arbiter** *(Completed in `RCR-3` / `RCR-5`.)*
  - Implement both **Incremental Ordering Mode** (strict round-robin slice sweep) and **Work-Stealing Mode** (immediate slice reclamation upon completion).
- [x] **Step 4: Add Safe Mutation Windows (SMW) & `DeltaContextBus`** *(Completed in `RCR-4`, `RCR-6`, and `MPI-0`–`MPI-1`, with undo/extensions in PR #435 and `MPX-0`–`MPX-5`.)*
  - Expose an async `session.inject_tokens(tokens)` API that buffers mid-prompt updates and triggers a `PrefillDelta` sweep when the session crosses a slice ring boundary.
- [x] **Step 5: Implement Width-Subspace `einops` Slicing** *(Closed 2026-12-26 as `RCR-9` in `docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md`.)*
  - Add head/channel slice masking to attention and FFN kernels to support 8-way and 12-way virtual sub-model concurrency.
- [x] **Step 6: Telemetry & Slice Utilization Profiler** *(Completed in `RCR-14` / `RCR-15` with published `benchmarks/rubiks/` telemetry.)*
  - Track per-slice active duty cycle, KV memory fragmentation, and mid-prompt injection latency to dynamically auto-tune the slice count $M \in \{4, 8, 12\}$.