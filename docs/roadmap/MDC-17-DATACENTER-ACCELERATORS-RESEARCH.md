<!--
  File: docs/roadmap/MDC-17-DATACENTER-ACCELERATORS-RESEARCH.md
  Purpose: MDC-17 (MULTI-DEVICE-COMPUTE-PLAN) — dated research note on data-centre
           accelerators (TPU, AWS Inferentia/Trainium, Intel Gaudi) and very large
           RAM / CXL memory tiers: what each would need, through which alternative
           engine, and whether any user needs it. No code.
  Inputs/Outputs: read-only research doc; no runtime behavior.
  Security Controls: NIST SP 800-53 SA-15 (evidence-based planning) — this records
           what is known and what is unknown; it does not claim support exists.
           No credentials, no hostnames, no personal data. No fabricated benchmarks.
  Dependencies: docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md, docs/roadmap/ALTERNATIVE-RUNTIMES-PLAN.md.
-->

# MDC-17 — Data-centre accelerators and very large RAM (research)

> Status: `[ ]` research note (no code). Dated 2026-12-11.
> This is a planning note, not a support claim. Re-check vendor docs/pricing/support
> matrices before any implementation or rental.

## Scope

MDC-17 asks for: what TPU / Inferentia/Trainium / Gaudi would need, through which
alternative engine, and whether any user needs it; plus very large RAM (huge pages,
CXL memory tiers).

## Summary

| Target | Can NEXUS use it today? | What it would need | Likely engine path | User need (current) |
|---|---|---|---|---|
| Google TPU | No | XLA/PJRT-compatible compiler/runtime path; TPU VM access; model compiled to XLA HLO/StableHLO; different memory/shape constraints than CUDA. | Alternative engine (ALR track), not the native `.nxm` runtime. A Rust path would be through PJRT bindings if a maintained, audited crate exists; otherwise a sidecar service boundary. | Low for current desktop/local-first users; only relevant if a user runs NEXUS on GCP TPU VMs. |
| AWS Inferentia / Trainium | No | AWS Neuron SDK / NeuronX runtime; models compiled ahead of time for Neuron; supported ops/kernel coverage varies by model. | Alternative engine / sidecar. Neuron is not a Vulkan/CUDA drop-in; native NEXUS kernels would not run on it. | Low for desktop users; possible for server-side hosted inference on AWS. |
| Intel Gaudi | No | Habana SynapseAI / Gaudi software stack; PyTorch HPU or supported inference runtime; driver + firmware matched to OS. | Alternative engine / sidecar. Not a wgpu/CubeCL target. | Low; niche data-centre users only. |
| Very large RAM (TB-class) | Partially (CPU path already works) | NUMA-aware pools (MDC-3), huge pages (`madvise`/Transparent Huge Pages policy), allocator/placement tuning, and CXL tier awareness. | Native NEXUS runtime (`nexus-runtime`) — this is the right place, not an alternative engine. | Medium for server operators; low for desktop. |

## Data-centre accelerators

### Google TPU

- **Reality:** TPUs are exposed through XLA/PJRT and Google Cloud TPU VMs. They are
  not CUDA devices and not Vulkan devices.
- **Gap:** NEXUS has no XLA/PJRT backend, no StableHLO export path, and no TPU
  buffer/runtime abstraction.
- **Rust-first option:** only viable if there is a maintained PJRT Rust binding with
  acceptable license and no unresolved advisories; verify on crates.io/OSV before
  adoption. Otherwise use an isolated sidecar (ALR boundary) rather than linking a
  large C++ stack into the default runtime.
- **Decision:** defer. No code until a real user needs TPU and the ALR sidecar
  boundary is accepted.

### AWS Inferentia / Trainium

- **Reality:** Neuron requires compile-ahead for the target NeuronCore version and
  has model/operator coverage constraints.
- **Gap:** no Neuron runtime integration, no Neuron artifact cache, no placement
  planner concept for NeuronCores.
- **Path:** alternative engine sidecar (ALR) that exposes the same NEXUS API
  contract; keep the main runtime free of AWS SDK/runtime deps.
- **Decision:** defer.

### Intel Gaudi

- **Reality:** Gaudi uses SynapseAI/HPU stacks; support is concentrated in PyTorch
  and Intel-provided runtimes.
- **Gap:** same as above — no backend, no runtime binding, no device inventory path.
- **Path:** alternative engine sidecar only if demanded.
- **Decision:** defer.

## Very large RAM / CXL

This is the one area that fits the native runtime:

- **Huge pages:** can reduce TLB pressure for large weight mmaps. Needs an opt-in
  policy (never force), fallback to normal pages, and measurement. Linux
  `madvise(MADV_HUGEPAGE)` / THP is the first candidate; Windows large pages
  require privileges and should not be a default.
- **NUMA:** already planned as MDC-3. Multi-socket machines need per-node pools
  and first-touch allocation before claiming “big RAM” support.
- **CXL memory tiers:** treat as another NUMA-like tier once the OS exposes it as
  such. Do not add CXL-specific code before Linux exposes the topology in a way
  the existing CPU topology probe can read.
- **Safety/perf:** large allocations must remain bounded (CWE-400) and never
  disable OOM safeguards; no `mlock` of unbounded regions by default.

## Recommendation

- Do **not** add TPU/Neuron/Gaudi code now. There is no current user evidence in
  this workspace requiring them.
- Keep the native runtime focused on CPU + wgpu/Vulkan/DX12/Metal + CUDA/ROCm/Metal
  vendor paths (MDC plan).
- If a data-centre accelerator becomes necessary, implement it as an alternative
  engine behind the existing API boundary (ALR plan), with its own CVE/SBOM and
  no default-build dependency.
- For very large RAM, finish MDC-3 (NUMA) first; then measure huge pages behind an
  opt-in flag.

## Evidence / sources to re-check

Re-check at implementation time (no URLs hard-coded as truth here; vendor docs move):
- Google Cloud TPU documentation (PJRT/TPU VM runtime requirements).
- AWS Neuron / NeuronX documentation (supported instance families, compiler/runtime).
- Intel Gaudi / SynapseAI documentation (supported OS/drivers).
- Linux kernel NUMA/THP/CXL documentation for the running kernel version.

*No code was added. No benchmark was run. This note only records the research
 conclusion for MDC-17.*
