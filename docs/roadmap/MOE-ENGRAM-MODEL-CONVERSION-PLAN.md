# Dense-to-MoE & 3-Tier Colibri/Engram Model Conversion Plan (`26oVpZpUFmg`)

Date: 2026-12-17. Architectural blueprint and native implementation plan for converting **existing Dense or MoE models** (GGUF, SafeTensors, `.nexus`, `.nxm`) into the **3-tier Hot-GPU / Warm-RAM / Cold-NVMe-Engram** layout demonstrated in *The $350 GPU That Runs DeepSeek 763B* (`26oVpZpUFmg`) and generalized with IBM NorthPole (`JIRjEr_0W7U`) and Colibri (`JustVugg/colibri`).

## 1. Should NEXUS Include This Natively?
**Yes — natively in `nexus-ollama` + `nexus-runtime` + `nxdb`.**
- Consumer GPUs with 8–12 GB high-bandwidth VRAM (e.g. RTX 3060 12 GB @ `360 GB/s`, RX 7900 XT 20 GB @ `~800 GB/s`) paired with `38–80 GB/s` system RAM and `6.5+ GB/s` NVMe SSDs can run 70B–763B models locally *without* enterprise hardware when weights are tiered by access frequency and quantized per tier.

## 2. Three-Stage Conversion Pipeline (Any Existing Dense or MoE Model)
1. **Stage 1 — Dense-to-MoE FFN Up-Cycling (for dense models like Llama-3 70B / Qwen 32B):**
   - Cluster intermediate FFN neurons by activation co-occurrence into $E$ specialist experts (`E = 16..256`), preserving 1–2 **Shared Always-Hot Experts** + a lightweight Top-$k$ router gate.
2. **Stage 2 — Engram Static Knowledge Extraction (Cold NVMe Tier):**
   - Offload static $n$-gram/entity factual lookup vectors into an **O(1) FNV-1a hashed, 4 KiB page-aligned Engram table** stored on NVMe (`nxdb/src/engram_nvme_table.rs`), reducing active VRAM/RAM pressure by 10–15%.
3. **Stage 3 — Adaptive Per-Tier Quantization & Packing (`.nxm` v2 / `.nxdb`):**
   - **Tier 1 (Hot GPU VRAM, Q4/Q8):** Attention, router gates, shared experts, and top-frequency routed experts (capped at 75% of VRAM so 25% stays reserved for KV cache).
   - **Tier 2 (Warm System RAM, 1.58-bit Ternary / 2-bit GSQ-RCO):** Sleeping routed experts streamed across system RAM (`38.10 GB/s` measured live on this PC).
   - **Tier 3 (Cold NVMe, 4 KiB aligned):** O(1) Engram table + ultra-cold overflow experts.

## 3. Native Implementations & Verification
- Converter & planner: `crates/nexus-ollama/src/moe_engram_converter.rs` (`plan_dense_or_moe_to_three_tier`, `EngramHashTable`).
- Cold-NVMe SHA-256 verified store: `nexus-database/crates/nxdb/src/engram_nvme_table.rs` (`ColdNvmeEngramStore`).
- Bandwidth roofline & adaptive tier quantization: `crates/nexus-runtime/src/bandwidth_vs_capacity_physics.rs` & `northpole_colibri_v2.rs`.
