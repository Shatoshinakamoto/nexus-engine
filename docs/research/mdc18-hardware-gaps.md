# MDC-18: Test Hardware Gaps & Short-Rental Decision Card

Date: 2026-12-17. Closes task `MDC-18` in [MULTI-DEVICE-COMPUTE-PLAN.md](../roadmap/MULTI-DEVICE-COMPUTE-PLAN.md): enumerates every compute backend where local evidence cannot be produced on the current single-socket AMD Windows 11 PC (Ryzen 9 5900X + Radeon RX 7900 XT + RX 580), lists the exact minimum hardware needed, estimated short-rental cost, and asks the owner for a go/no-go decision per target.

## 1. Current Local PC Coverage (Already Verified)

| Hardware on Owner PC | Covered Rows | Status |
|---|---|---|
| AMD Ryzen 9 5900X (12C/24T, AVX2, 96 GB DDR4) | CPU `wgpu`/AVX2/Q4_K/Q5_K/Q6_K/BF16, `nxdb`, `nexus-fm-sys` | **Verified locally** |
| AMD Radeon RX 7900 XT (20 GB VRAM, RDNA3) | `wgpu` Vulkan & DX12 (`gpu-test` `max_abs_error: 0.0`, `MDC-19` partial) | **Verified locally** |
| AMD Radeon RX 580 (8 GB VRAM, Polaris) | Mixed-GPU Vulkan sharding (`P2P-AI`), `MDC-19` | Vulkan driver fault noted on CubeCL spike |

## 2. Hardware Gaps Requiring External / Rented Access

| Roadmap Row | Target Hardware | Minimum Evidence Needed | Estimated Short-Rental Cost | Owner Decision |
|---|---|---|---|---|
| `MDC-10` (CUDA / `cubecl-cuda` / `cudarc`) | 1× NVIDIA RTX 4090 or L4 (24 GB VRAM, Linux) | Parity + tok/s vs `wgpu` on the same GPU (1–2 hr run) | ~\$0.40–\$0.80 / hr (~\$2 total) | `[ ]` Approve / Defer |
| `MDC-11` (ROCm / `cubecl-hip` Linux) | 1× AMD RDNA3/CDNA Linux host (or dual-boot Linux on RX 7900 XT) | Parity + tok/s vs `wgpu` Vulkan on RX 7900 XT | \$0 (local Linux boot) or ~\$1.50 / hr | `[ ]` Approve / Defer |
| `MDC-12` (Apple Metal) | 1× Apple Silicon Mac (M2/M3/M4, 16–32 GB unified RAM) | Native Metal vs `wgpu` Metal parity + tok/s | ~\$1.00–\$2.00 / hr (macOS cloud VM) | `[ ]` Approve / Defer |
| `MDC-3` (NUMA-aware pools) | 2-socket EPYC / Xeon Linux VM (≥2 NUMA nodes) | Remote-memory traffic & tok/s vs flat pool | ~\$1.00–\$2.00 / hr | `[ ]` Approve / Defer |
| `MDC-13` (NPUs via `ort` 2.0) | Intel Core Ultra NPU / AMD Ryzen AI XDNA / Snapdragon X | 1 embedding or Whisper run archived per NPU | Physical laptop or deferred until `ort` 2.0 GA | `[ ]` Approve / Defer |
| `MDC-14` (NCCL / RCCL Tensor Split) | 2× NVIDIA or 2× AMD ROCm GPUs with peer-to-peer link | All-reduce tensor split parity + speedup vs pipeline split | ~\$2.00–\$4.00 / hr | `[ ]` Approve / Defer |

## 3. Recommended Priority Order
1. **Zero-cost first**: Run `MDC-11` ROCm/HIP verification on the existing RX 7900 XT under Linux (or WSL2 ROCm when supported) and complete `MDC-15` two-node loopback CPU farm tests locally.
2. **Lowest-cost cloud validation (~\$5 total)**: One 2-hour NVIDIA RTX 4090 rental covers `MDC-10` (`cudarc` / `cubecl-cuda`), and a brief 2-socket Linux instance covers `MDC-3` NUMA pools.
3. **Defer until demand**: `MDC-12` (Apple Metal) and `MDC-13` (NPUs) remain honestly marked `not available on current host` until hardware is provisioned.
