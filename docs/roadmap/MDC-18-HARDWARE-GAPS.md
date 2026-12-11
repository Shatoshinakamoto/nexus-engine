<!--
  File: docs/roadmap/MDC-18-HARDWARE-GAPS.md
  Purpose: MDC-18 (MULTI-DEVICE-COMPUTE-PLAN) — list the hardware gaps that block
           verification of specific MDC rows, with the minimum evidence needed and
           a cost/rental option for each, so the owner can decide what to rent or
           buy. This is a decision card, not a claim that any gap is closed.
  Inputs/Outputs: read-only planning doc; no code, no device access.
  Security Controls: NIST SP 800-53 SA-15 (development process evidence) — rows
           that lack the named hardware stay "not started"/"partial", never "done".
           No credentials, no hostnames, no personal data.
  Dependencies: docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md, docs/features/gpu-backends.md.
-->

# MDC-18 — Test hardware gaps (decision card)

> Status: `[ ]` — owner decision needed. This page lists what evidence is
> missing and how to get it; it does **not** mark any MDC row done.

## Why this exists

Several MDC rows can be implemented and unit-tested in the cloud, but their
acceptance requires a real device class (NVIDIA CUDA, Apple Metal/ANE, a
multi-socket NUMA box, an NPU, or a second real AMD GPU that is not faulted).
The GPU safety rule also means the owner must explicitly consent to any
device-creating GPU run on their PC. This card makes the gaps explicit so the
owner can pick the cheapest path to evidence.

## Gaps

| Gap | Blocks | Minimum evidence needed | Cheapest path (verify before renting) |
|---|---|---|---|
| Owner consent + bounded parity run on the RX 7900 XT (Vulkan, visible now) | MDC-7 parity half, MDC-8, MDC-9 owner-PC split run | Run the `#[ignore]`d Q8 parity / a small real-model matvec on the 7900 XT with the owner watching; archive tok/s, parity error, and that no TDR/display glitch occurred. | No rental — use the owner's PC after explicit "yes, run the bounded GPU test". Kill on any display glitch and never retry. |
| RX 580 Vulkan driver fault (MDC-19 note) | MDC-6 "both GPUs listed with VRAM+display flag" full close, MDC-7 "both GPUs" half | Either a driver fix that makes the RX 580 enumerate/run under Vulkan, or a DX12-path parity run if the backend supports it; record the fault as-is until then. | No rental; driver/OS update on the owner PC, or accept the 580 as "listed but faulted" per MDC-19. |
| One NVIDIA GPU (CUDA) | MDC-10, MDC-14 CUDA side, MDC-19 cuda spike | A Linux box with one CUDA-capable GPU (even a small T4/L4/A10). Run Q8_0 matvec parity + attention parity vs CPU reference, tok/s vs wgpu on the same card, archived. | Short cloud GPU rental (on-demand, 1–2 hours) or any spare NVIDIA card. Confirm driver/CUDA version and price at rent time. |
| One AMD ROCm-capable GPU (Linux) | MDC-11, MDC-14 ROCm side, MDC-19 hip spike | Linux + ROCm-supported AMD GPU (RDNA3 7900 XT is in-family; verify against AMD's current ROCm support matrix at run time). Parity + tok/s vs wgpu, archived. | Owner PC dual-boot Linux with ROCm, or a short ROCm cloud rental. Verify the exact GPU against AMD's current matrix. |
| Apple Silicon (Metal) | MDC-12 | One Apple Silicon Mac. Run the same parity suite on Metal and compare tok/s vs wgpu-Metal, archived. | Borrow/rent a Mac mini (M-series) for a few hours; or an owner's Mac if available. |
| Multi-socket / multi-NUMA machine | MDC-3 acceptance (lower remote-memory traffic / higher tok/s than flat pool) | A 2-socket or 2+ NUMA-node Linux host. Run the thread/NUMA curve and the flat-vs-NUMA pool comparison, archived. | Short bare-metal/cloud multi-socket rental; alternatively QEMU NUMA emulation can exercise the code path but does NOT count as the hardware acceptance. |
| >64 logical CPUs (Windows processor groups) | MDC-2 Windows-group acceptance | A Windows host with >64 logical CPUs, or a VM configured with multiple processor groups. Confirm the process uses >64 logical CPUs. | Rare; document as untested until such a host exists. Windows 11 default spreading is noted in the roadmap. |
| NPU (Intel NPU / AMD XDNA / Qualcomm / Apple ANE) | MDC-13 | One device per NPU class, with the vendor runtime available. Run one ONNX/ort execution-provider inference and archive it. | Use whatever NPU the owner's laptop/PC already has first; otherwise defer until `ort` 2.0 is stable (roadmap). |
| Two real GPUs in one box (both healthy) | MDC-9 owner-PC split, MDC-14 | Two working GPUs enumerated at once; run one model split across both vs each alone, parity + tok/s archived. | Owner PC once RX 580 fault is resolved, or two GPUs in a rented box. |

## Rules

- No row moves to `[x]` without an archived `HistoryTest` run on the named
  hardware (project rule, NIST AU-10/SI-7).
- No GPU test runs without the owner's explicit consent; every run is small and
  time-bounded; on any display glitch kill the process and never retry
  (docs/security/gpu-safety-rules.md).
- Do not buy/rent anything automatically. This card is for the owner to decide.
- Re-check prices and vendor support matrices at the time of rental; do not
  treat the table above as current pricing.

## Suggested order (lowest cost first)

1. Owner-consented bounded parity run on the RX 7900 XT (free, unblocks MDC-7
   half / MDC-8 evidence path).
2. RX 580 driver investigation (free).
3. One short NVIDIA cloud rental if CUDA evidence is wanted (MDC-10/14/19).
4. Apple Silicon borrow/rental (MDC-12).
5. Multi-socket rental only when MDC-3 is actively being closed.

*Decision owner: project owner. Status: awaiting decision.*
