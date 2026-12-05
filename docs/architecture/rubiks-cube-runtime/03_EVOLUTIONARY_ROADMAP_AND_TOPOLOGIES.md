# 03: Evolutionary Roadmap & Advanced Cube Topologies

## 1. Evolutionary Phases

### Phase 1: Static Partitioned Virtualization (4 / 8 / 12-Way Split)
* Single resident model weights in RAM/VRAM.
* Fixed $N_Z 	imes N_X$ grid partitioning across $N$ concurrent sessions.
* Deterministic cyclic ring scheduler + isolated per-session KV page tables.

### Phase 2: Dynamic Work-Stealing & Mid-Prompt Mutation
* Asynchronous slice reclamation as sessions hit `<EOS>` or external tool-call pauses.
* Control-plane mailbox supporting live mid-prompt steering, context injection, and rollback checkpoints per virtual session.

### Phase 3: Per-Session Virtualized Models (Hot-Swappable Slice Adapters)
* Each virtual session $V_i$ attaches lightweight, rank-decomposed **Per-Slice LoRA / Steering Deltas** ($\Delta W_{z,x}^{(i)} = A_{z,x}^{(i)} B_{z,x}^{(i)}$) on top of the shared frozen base weights.
* **Result:** A single base model in RAM behaves simultaneously as 8–12 specialized models (e.g., Coder, Planner, Critic, SQL Specialist) with $<1\%$ additional memory footprint.

### Phase 4: Self-Speculative Cube Folding (Draft + Verify in One Cube)
* Dedicate half the cube's $X$-slices (or early $Z$-blocks) to fast draft generation for session $V_i$, while the remaining slices verify draft tokens in parallel during the same sweep cycle—achieving speculative decoding speedups without loading a second draft model.

---

## 2. Hardware & NUMA Topology Mapping

* **CPU / System RAM (NUMA-Aware):** Pin $Z$-layer blocks across NUMA nodes so each socket executes local memory reads without cross-interconnect saturation.
* **Hybrid CPU + GPU Execution:** Pin hot early/late layers ($Z_0, Z_{	ext{last}}$) and active $X$-slices on GPU VRAM while streaming middle $Z$-blocks from pinned system RAM via asynchronous DMA transfers synchronized to the slice clock.
* **Cache Locality Optimization:** Size $X$-slices so each slice's active weight tile fits cleanly within L2/L3 CPU cache or GPU SRAM/L2 cache, turning memory-bandwidth-bound sweeps into cache-resident compute bursts.

---

## 3. Developer Implementation Checklist for `nexus-engine`

- [x] **Step 1 — Tensor View Abstraction:** Implement `WeightSliceDescriptor` over existing weight loaders (`GGUF` / `safetensors` / `.nexus`) with zero-copy stride arithmetic. *(Completed in `RCR-1` / `RCR-2`, `docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md`.)*
- [x] **Step 2 — Isolated Session State:** Decouple KV-cache and residual activation buffers from global model state into `VirtualSessionContext`. *(Completed in `RCR-2` / `RCR-3`.)*
- [x] **Step 3 — Cyclic Ring Scheduler:** Implement Mode A (Deterministic Ring) and Mode B (Work-Stealing Free-Slice Queue) in the `nexus-engine` execution loop. *(Completed in `RCR-3` / `RCR-5`.)*
- [x] **Step 4 — Safe Mutation Windows:** Add the per-session `ControlPlaneMailbox` checked between $(Z, X)$ slice transitions for mid-prompt injection. *(Completed in `RCR-4`, `RCR-6`, and `MPI-0`–`MPI-1`, extended by `MPX-0`–`MPX-5`.)*
- [x] **Step 5 — Per-Session Adapter Overlay:** Add optional low-rank $\Delta W_{z,x}^{(i)}$ hooks inside the slice GEMM/attention kernel for true per-session model specialization. *(Completed for per-session adapter/LoRA overlay in `RCR-8` and `2026-12-02_013610Z_lora-dp-real_c08c447`; width-subspace slicing tracked separately in open `RCR-9`.)*
- [x] **Step 6 — Telemetry & Benchmarking:** Measure tokens/sec/GB-RAM across 1, 4, 8, and 12 concurrent virtual sessions against baseline one-shot execution. *(Completed and published in `RCR-14` / `RCR-15` and `benchmarks/rubiks/` 33-run `results.jsonl`.)*
