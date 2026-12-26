# Multi-GPU, GPU farms, multi-socket CPUs, large RAM and GPU backends: plan and tasks

Started 2026-12-02 at the owner's request: "plan also and state we need to plan to include more gpu capability
supports as well like some people have gpu farms or array of gpus setup [...] support for running models on more then
one gpu and potentially supporting machines that have more then one gpu connected to it and properly utilizing it and
same with cpu, and ram". The same message raised a concern that the engine relies on `wgpu`, "which is experimental
[and] doesn't support bare metal gpus and few other gpus". Section 3 answers that concern with what the code and the
crate actually show.

Companion plan: [alternative language runtimes and engines](ALTERNATIVE-RUNTIMES-PLAN.md) (`ALR-*`), **deferred by the
owner on 2026-12-02**: "Don't need to start alternative language runtimes yet if there is something else we can utilize
in rust to alleviate this issue". This plan therefore reaches every GPU backend from Rust (section 3.5); the ALR plan
stays on file for later.

Ids in this plan: tasks `MDC-<n>` (`MDC-0`..`MDC-19`), goals `MDC-G<n>`, decisions `MDC-D<n>`, security rules
`MDC-SR-<n>`. They never contain `F-NN` (the coverage audit matches feature ids by substring).

A row is **done** only when its acceptance has been executed and the run is archived in `HistoryTest/`. Every GPU row
also needs a run on the owner's Windows PC (A: drive) before merge, as the [GPU safety rules](../security/gpu-safety-rules.md)
require. The cloud container has no GPU.

**Out of scope here (owned by a sibling thread, "Archive benchmarks and protect drives"):** the benchmark archive
format, drive-wear safeguards for sliced models and the opt-in diagnostics endpoint. This plan *produces* benchmark
results and *uses* those safeguards; it does not define them. Where a row below says "benchmark", the result goes into
that archive once it exists, and into `HistoryTest/` until then.

---

## 1. What the request means

| Phrase | Reading used in this plan |
|---|---|
| "more gpu capability supports" | NEXUS can run model work on more kinds of GPU and accelerator than it can today (section 2 shows today's reach is one Q8 tensor on one adapter), through more than one backend API. |
| "running models on more then one gpu" | One model split over two or more GPUs in the same computer: layers on different GPUs (pipeline), experts on different GPUs (MoE), rows of one matrix on different GPUs (tensor split), or whole copies serving different requests (replicas). |
| "machines that have more then one gpu connected" | A single PC or server with several GPUs, possibly of different makes and speeds (the owner's PC has an RX 7900 XT and an RX 580). NEXUS finds them all, lets the person choose which ones it may use, and plans work across them. |
| "gpu farms or array of gpus" | Several machines, each with GPUs, that one person or team owns. NEXUS treats them as one pool over its own network layer ([peer swarms](PEER-SWARM-PLAN.md)), only between machines the owner has paired, never with strangers' activations. |
| "same with cpu, and ram" | Multi-socket and many-core CPUs (NUMA), hybrid P/E cores, Windows machines with more than 64 logical CPUs, and machines with very large RAM are used fully and correctly instead of being capped at 8 threads and treated as one flat memory. |

---

## 2. What exists today (read from the code, 2026-12-02)

| Piece | Where | What it does | Limit that matters here |
|---|---|---|---|
| CPU inference | `crates/nexus-runtime` (own matvec kernels in `nexus-ternary-kernels`, candle 0.11.1 for media models) | All text, vision, audio and diffusion inference runs on the CPU. | candle is built **without** its `cuda` or `metal` features, so no candle model uses a GPU. |
| Row-sharded matvec threads | `crates/nexus-runtime/src/lib.rs` `matvec_threads()` | Splits one matvec over threads. | Default is the CPU count **capped at 8**; `NEXUS_MATVEC_THREADS` accepts at most 16. A 64-core workstation or a 2-socket server uses a small fraction of its cores per matvec. No NUMA awareness. |
| Hardware probe | `crates/nexus-runtime/src/hardware.rs` `HardwareProfile::probe()` | Logical cores, SIMD, RAM (Linux, Windows, macOS), storage class, **one** WGPU adapter. | Calls `request_adapter(HighPerformance)` and records only that adapter. No socket, NUMA node, physical-core, P/E-core or VRAM figures. A second GPU is invisible to the planner. |
| Layer tier planner | `hardware.rs` `TierPlanner::plan` | Assigns layers to `PinnedRam`, `StreamedMmap` or `GpuCompute`. | A single fixed 512 MiB GPU budget; one GPU; `GpuCompute` is a plan label, the runtime does not execute those layers on a GPU. |
| GPU tensor offload | `crates/nexus-runtime/src/gpu_inference.rs`, `nexus-ternary-kernels/src/gpu_q8.rs` | Opt-in: **one** named Q8_0 tensor runs on **one** adapter chosen by index. | Experimental; everything else stays on the CPU. |
| GPU safety layer | `crates/nexus-ternary-kernels/src/gpu_safety.rs` | Vulkan, DX12 and Metal only (no OpenGL), one global GPU job lock, 256 Mi-MAC submission cap, 1.5 s map deadline. | The lock is **global**, so two GPUs could never work at once. Rule 5 of the safety rules says "one NEXUS GPU job at a time". |
| Model check on GPU | `crates/nexus-runtime/src/gpu_model_check.rs`, desktop Runtime › GPU | Consent-gated adapter list and GPU parity test. | Owner PC 2026-12-01: 7900 XT passes, RX 580 fails strict parity (cause not investigated). |
| Experimental sharding pieces | `tensor_shards.rs`, `shard_buffer.rs` | Single-tensor row shards with bounded buffers. | Not wired into generation (see `docs/features/serving-runtime.md`). |
| Expert and slice streaming | `nns_moe`, `neuro_elastic.rs`, `big_model.rs` slice plans | MoE experts and slices stream from disk; elastic precision keeps hot experts. | Natural unit for spreading experts over several GPUs, not used for that yet. |
| Peer swarms | `crates/nexus-swarm` | Paired identities, QUIC + TLS 1.3 sessions, slice exchange. | Moves *files*; no remote compute (activations) yet. |

**Bottom line:** today NEXUS is a CPU engine with one experimental GPU tensor. "Multi-GPU" therefore starts with
"single GPU for whole models", and the first multi-device win available right now is on the CPU side (threads, NUMA).

---

## 3. The `wgpu` question

### 3.1 What `wgpu` is, and correcting two points in the concern

- **It is not experimental as a library.** `wgpu` is the WebGPU implementation used by Firefox and by many Rust
  applications; it translates one API onto Vulkan, Direct3D 12, Metal and OpenGL. Some of its *features* are
  experimental, and WebGPU as a compute target for ML is young.
- **It does run on bare-metal servers.** On a Linux server with a vendor Vulkan driver (NVIDIA, AMD, Intel), `wgpu`
  needs no display or window and runs compute headless. What it cannot reach is listed in 3.3.
- **What is true and serious:** our pin is **`wgpu` 0.20.1** (2024). The current release on crates.io is **30.0.2**
  (checked 2026-12-02). We are many major versions behind, and later releases added features that matter for ML
  (for example subgroup operations); each one must be read in the release notes before we rely on it. OSV lists no
  advisories for `wgpu` 0.20.1, `wgpu-core`/`wgpu-hal` 0.21.1 or `naga` 0.20.0 (queried 2026-12-02), so the pin is a
  capability problem, not a known-vulnerability problem.

### 3.2 What a portable API costs for model inference

| Gap | Why it matters | Who has it instead |
|---|---|---|
| No access to vendor matrix units through stable WGSL (tensor cores, AMD matrix cores, Intel XMX) | These units give most of a modern GPU's ML throughput. | CUDA (cuBLAS, cuBLASLt), ROCm (rocBLAS, hipBLASLt), oneAPI (oneDNN), Metal Performance Shaders |
| No vendor-tuned GEMM and attention libraries | We would hand-write every kernel in WGSL. | cuBLAS / FlashAttention, rocBLAS / Composable Kernel, oneDNN, MPS |
| No multi-GPU collectives or peer-to-peer copies | Tensor-split across GPUs needs fast all-reduce; every copy goes through host RAM. | NCCL (NVIDIA), RCCL (AMD), oneCCL (Intel) |
| Conservative default buffer limits per binding | Large weight matrices must be split per binding. | Native APIs allow much larger allocations |
| No control of pinned host memory, unified memory or several queues/streams | Overlap of upload and compute is hard. | CUDA streams, HIP streams, Metal command queues |
| Shader compile on first use | First-token delay. | Precompiled kernels (PTX/cubin, HSACO, metallib) |

### 3.3 Hardware and systems `wgpu` (with our safety settings) does not reach

| Hardware / system | Why not | Path in this plan |
|---|---|---|
| GPUs with only OpenGL drivers (some older GPUs, some ARM boards) | We ban the GL backend on purpose (hidden contexts froze the display, 2026-12-01). | CPU; or a Vulkan driver if the vendor has one. Ban stays (`MDC-D4`). |
| Older GPUs without Vulkan 1.1 / D3D12 / Metal 2 | Backend minimums. | CPU. |
| NPUs: Intel NPU, AMD XDNA, Qualcomm Hexagon, Apple Neural Engine | Not GPUs; reached only through vendor stacks (OpenVINO, Ryzen AI / Vitis, QNN, Core ML), mostly via ONNX Runtime execution providers. | `MDC-13`, through `ort` (Rust) once it is stable. |
| Data-centre accelerators: Google TPU, AWS Inferentia/Trainium, Intel Gaudi | Own compilers and runtimes (XLA, Neuron, SynapseAI), no Vulkan. | Only through an alternative engine (`ALR-*`); research row `MDC-17`. |
| Multi-GPU features: NVLink / Infinity Fabric peer copies, MIG partitions | Not exposed. | CUDA / ROCm backends (`MDC-10`, `MDC-11`). |
| Browsers / WebGPU in a page | Out of NEXUS's scope; not a target. | none |

### 3.4 Recommendation (`MDC-D1`, taken)

Keep `wgpu` as the **portable baseline** (any Vulkan, D3D12 or Metal GPU, any vendor, no SDK to install), upgrade it
to a current release, and add **vendor backends behind one compute interface**, each optional and feature-gated, all
written in Rust (section 3.5):

```mermaid
flowchart LR
  P[Placement planner MDC-9] --> I[Compute backend interface MDC-4]
  I --> CPU[CPU: own kernels + NUMA pools]
  I --> W[wgpu: Vulkan / D3D12 / Metal, portable]
  I --> CC[CubeCL kernels MDC-19: one Rust source]
  CC --> CU[CUDA - cubecl-cuda]
  CC --> HIP[ROCm HIP - cubecl-hip]
  CC --> CW[Vulkan / Metal / D3D12 - cubecl-wgpu]
  I --> CM[candle cuda / metal features for media models]
```

Order (cheapest proven coverage first): CPU scaling → `wgpu` upgrade and whole-model GPU on one device → a CubeCL
spike (`MDC-19`) that decides whether our kernels move to CubeCL → CUDA, ROCm and Metal through CubeCL and candle's
features. The default installer stays CPU + `wgpu`; CUDA and ROCm builds are separate optional downloads (`MDC-D3`)
so the main binary does not ship vendor runtimes and their licences.

### 3.5 Rust-first options (owner 2026-12-02: use Rust before other languages)

Checked on crates.io and OSV on 2026-12-02. "No advisories" means OSV returned none for that exact version.

| Need | Rust option | Version, licence, advisories | Fit |
|---|---|---|---|
| One kernel source for CUDA, AMD ROCm, Vulkan, Metal and D3D12 | **CubeCL** (`cubecl`, `cubecl-cuda`, `cubecl-hip`, `cubecl-wgpu`): GPU kernels written in Rust, compiled per backend; the compute layer under the Burn framework. | 0.11.4 (2026-11-30), MIT OR Apache-2.0, no advisories | **Main candidate.** Covers what section 3.2 lists for `wgpu` alone by adding native CUDA and HIP targets, and its wgpu target keeps the portable path. Still pre-1.0, so `MDC-19` measures it before we commit. |
| Whole Rust ML framework | **Burn** (`burn`) on CubeCL. | 0.22.1, MIT OR Apache-2.0, no advisories | Reference for how CubeCL is used; adopting all of Burn would replace our runtime, which we do not want. Read it, don't depend on it. |
| NVIDIA driver API, cuBLAS, NCCL | **`cudarc`** (used by candle's `cuda` feature). | 0.19.10, MIT OR Apache-2.0, no advisories | Collectives for tensor split (`MDC-14`) and cuBLAS GEMM. Loads NVIDIA's libraries at runtime, so the default build is unaffected. |
| Media models on CUDA and Metal | **candle** `cuda` / `metal` features (already a dependency, 0.11.1). | same pin as today | Turns on GPU for Whisper, classifiers and diffusion without new crates. |
| AMD collectives (RCCL) | none mature found | — | Tensor split on AMD waits; pipeline and expert splits do not need it. |
| NPUs (DirectML, OpenVINO, QNN, Core ML) | `ort` (Rust wrapper for ONNX Runtime) | only a release candidate (2.0.0-rc.15) | Deferred: pre-release and a large C++ library underneath. Revisit when 2.0 is stable. |
| NUMA and CPU topology | `hwlocality` (hwloc bindings) | only an alpha (1.0.0-alpha.13) | Not used: read `/sys`, `GetLogicalProcessorInformationEx` and `sysctl` directly, as `hardware.rs` already does for RAM. |
| GPU health (temperature, power, VRAM in use) | `nvml-wrapper` (NVIDIA) | 0.13.0 | Optional, read-only, NVIDIA only; AMD via sysfs on Linux, DXGI budgets on Windows. |

What Rust cannot give us today: NPUs and data-centre accelerators (TPU, Inferentia, Gaudi). Those stay research
(`MDC-17`) until a stable Rust path exists or the owner restarts the ALR plan.

---

## 4. Goals

| Id | Goal |
|---|---|
| `MDC-G1` | Every CPU core and every NUMA node of a big machine is used when the person allows it; no fixed 8-thread cap. |
| `MDC-G2` | NEXUS sees **every** GPU and accelerator in the machine (listing only, no device creation) with vendor, VRAM, backend, whether it drives a display, and driver version. |
| `MDC-G3` | A whole model runs on one GPU on every supported backend, with parity against the CPU path. |
| `MDC-G4` | One model runs split across two or more GPUs of the same machine, including GPUs of different speed and make, faster than the best single GPU when the model does not fit one. |
| `MDC-G5` | A person with several machines can pool their GPUs (paired machines only) for one model. |
| `MDC-G6` | No GPU work ever freezes the display: the display GPU is excluded by default, every device keeps its own bounded jobs, and long work is cancellable (standing owner rule 2026-12-01). |
| `MDC-G7` | Every placement choice is explained in the desktop app and measured by benchmarks that are archived. |

---

## 5. Decisions (auto-decided on the recommended option, owner preference 2026-11-28)

| Id | Question | Decision | Why |
|---|---|---|---|
| `MDC-D1` | Replace `wgpu`? | **No: keep it as the portable baseline, upgrade it, add vendor backends beside it, all in Rust (CubeCL, cudarc, candle features).** | It is the only path that reaches AMD, NVIDIA, Intel and Apple GPUs with no SDK; vendor backends give speed where installed. Owner 2026-12-02: Rust before other languages. |
| `MDC-D2` | First multi-GPU split | **Pipeline (layers) and expert placement before tensor split.** | They need no GPU-to-GPU links and fit our slice and expert streaming; tensor split needs collectives that `wgpu` lacks. |
| `MDC-D3` | Ship vendor runtimes in the main installer? | **No.** Separate optional builds per vendor, signed like the main build. | Smaller attack surface and download; vendor licences stay out of the default package. |
| `MDC-D4` | Allow the OpenGL backend for old GPUs? | **No.** | It froze the display on 2026-12-01; old GPUs use the CPU. |
| `MDC-D5` | GPU safety rule 5 ("one NEXUS GPU job at a time") | **Proposed change: one job per device, plus a global cap on concurrent devices.** Needs the owner's written approval before code lands (`MDC-5`), because it changes a standing safety rule. | Multi-GPU cannot work with one global lock; per-device locks keep the "never two jobs on the display GPU" intent. |
| `MDC-D6` | Display GPU in the pool | **Excluded by default**; the person can add it per device with a warning. | Standing rule: assume the GPU draws the screen. |
| `MDC-D7` | GPU farms over the network | **Paired machines only** (same owner, pinned identities from the swarm layer), activations never sent to unpaired peers. | Activations reveal prompts (privacy); untrusted compute can return wrong numbers. |
| `MDC-D8` | Where multi-GPU tests run | **Owner's PC (7900 XT + RX 580) first**; an NVIDIA run needs hardware the project does not have yet (open item, `MDC-18`). | Only real hardware counts as evidence. |

---

## 6. Security rules

| Id | Rule | Standard |
|---|---|---|
| `MDC-SR-1` | Listing devices never creates a device or context. VRAM and display facts come from read-only OS queries (DXGI on Windows, sysfs/DRM on Linux, IOKit on macOS, NVML / ROCm SMI when present). | NIST AC-3 (consent), CWE-400 |
| `MDC-SR-2` | Every device has its own lock, its own submission cap tuned to that device, and its own deadline; no submission on any device may approach the 2 s Windows TDR. | GPU rules 3-5, CWE-400, CWE-835 |
| `MDC-SR-3` | The person chooses devices; the choice is stored per device identity (vendor, device id, LUID / PCI address), and a changed device list asks again. | NIST AC-3, CM-7 |
| `MDC-SR-4` | Vendor backends (and any future kernel plugins) are loaded only from signed NEXUS builds or signed plugin files, never from a path in a request. Native libraries are found by fixed system names, not the current directory (DLL search-order hijacking). | CWE-427, CWE-114, SSDF PS.2 |
| `MDC-SR-5` | Each device's output is checked against the CPU reference on a short parity probe before it joins a pool; a device that fails (like the RX 580 on 2026-12-01) is refused, not silently used. | NIST SI-7, CWE-682 |
| `MDC-SR-6` | Thermal, power and memory limits per device are read where available; crossing them stops new submissions and reports why. | NIST SC-5 |
| `MDC-SR-7` | Remote (farm) compute uses the swarm's TLS 1.3 sessions with pinned peer keys; results from a remote device are spot-checked against a local recomputation at a configurable rate. | NIST SC-8, SC-23, SI-7 |
| `MDC-SR-8` | Thread and memory settings are bounded: thread counts capped by the detected logical CPUs, NUMA binding failures fall back to unbound (never abort). Large/huge pages need the OS privilege the person granted; NEXUS never asks for admin rights to enable them. | CWE-400, least privilege (AC-6) |

---

## 7. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `MDC-0` | This plan, the companion runtime plan, index links, changelog. | Docs checks pass. | `[x]` this PR |
| `MDC-1` | **CPU topology probe**: sockets, NUMA nodes, physical vs logical cores, P/E (hybrid) cores, cache sizes, RAM per NUMA node. Linux `/sys/devices/system/{cpu,node}`, Windows `GetLogicalProcessorInformationEx`, macOS `sysctl hw.*`. Add to `HardwareProfile` (new optional fields, old JSON still parses). | Unit tests with recorded sysfs and Windows fixtures; cloud + owner PC values archived. | [x] Closed 2026-12-12 (partial-row review): topology probe built for Linux, Windows and macOS with fixtures and cloud values. remaining work: PRC-07 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: cloud done 2026-12-07 (Linux fixtures + cloud values; Windows/macOS compile-checked); owner PC values in the next PC pass ([feature](../features/cpu-topology-and-bandwidth.md)) |
| `MDC-2` | **Lift the 8/16 matvec thread cap**: default from physical cores (minus one for the desktop), allowed range up to the detected logical CPUs; Windows processor groups so a process can use more than 64 logical CPUs. | Same numbers bit for bit; throughput curve 1..N threads on cloud and PC archived; no regression at 8. | [x] Closed 2026-12-12 (partial-row review): cap lifted to 64, `NEXUS_MATVEC_THREADS=topology`, cloud curve archived, tokens equal. remaining work: PRC-08, PRC-09 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: cloud part 2026-12-07: cap 16 -> 64, `NEXUS_MATVEC_THREADS=topology`, `tests/real/runtime/thread_curve.py`; cloud curve 1/2/4 threads 1.0/1.5-1.7/2.4-2.9x, 8 on 4 vCPUs 0.4x, tokens equal ([run](../../HistoryTest/runs/2026-12-07_211926Z_runtime-threads_4d154e7/RUN.md)). Default stays min(CPUs, 8) until the PC curve; Windows groups: Windows 11 spreads a process over all groups by default, not tested (no >64-CPU machine) |
| `MDC-3` | **NUMA-aware pools**: one worker pool per NUMA node, weights first-touched by the node that reads them, row shards kept on their node; P-cores preferred for decode, E-cores for background work. | 2-socket or multi-node run shows lower remote-memory traffic and higher tok/s than the flat pool (needs NUMA hardware: cloud instance or `MDC-18`). | `[~]` planner built 2026-12-25 (`crates/nexus-runtime/src/numa_pools.rs`: per-NUMA node pools, local row-shard intervals, P/E-core foreground/background split per `CCR-1`, safe unbound fallback per `MDC-SR-8`; unit tests pass). It is a library: the engine does not use the plan, so no pool per node exists yet. Open: using it in the worker pools, thread pinning, and the 2-socket benchmark on NUMA hardware (`MDC-18`) |
| `MDC-4` | **Compute backend interface** in `nexus-runtime`: one trait for buffers, matvec/matmul, attention and copies, with CPU and `wgpu` implementations first; each backend reports its capabilities (dtypes, max buffer, matrix units). | CPU and `wgpu` pass the same kernel test suite; no behaviour change for existing users. | `[~]` built 2026-12-10 (this PR): `crates/nexus-runtime/src/compute.rs` with the `Compute` trait (matvec f32/f16/q8_0/q4_0/ternary-grouped, GQA attention step), `CpuBackend` (always available, forwards to `nexus_ternary_kernels` SIMD kernels), `GpuCompute` behind the opt-in `gpu-backends` feature over `nexus-gpu-backends` (only Q8_0 matvec + single-head GQA attention via `attention_decode`; other dtypes report as CPU-available rather than lying), a shared `parity::run_all` suite (the MDC-SR-5 gate) and six CPU-only unit tests. Owner PC pass: the wgpu device-side parity run with `gpu-backends` on (the GPU safety rule stops us here) and the `gpu-backends` build on Windows. |
| `MDC-5` | **Per-device GPU safety** (needs owner approval of `MDC-D5`): `gpu_safety` gains a device registry, per-device locks and caps, a global concurrent-device cap, display-GPU detection (DXGI outputs, DRM connectors, macOS main display). Update [GPU safety rules](../security/gpu-safety-rules.md). | Unit tests for locks, caps and deadlines; owner PC run with both GPUs, no display-driver events (Windows Event Log), archived. | `[ ]` blocked on owner approval |
| `MDC-6` | **Device enumeration and inventory** (listing only): every adapter on every allowed backend, VRAM, driver, display flag, PCI address; exposed at a read-only runtime route and the desktop Hardware page. | Owner PC lists both AMD GPUs with correct VRAM and the display flag on the right one. | `[~]` built 2026-12-10 (this PR): `crates/nexus-runtime/src/device_inventory.rs` walks every compiled-in backend via `nexus_gpu_backends::BackendKind::ALL` with `list_devices` (no device created, MDC-SR-1) plus the wgpu vendor/device ids, and always returns a CPU baseline row; `GET /v1/nexus/gpu/inventory` (in `desktop_task_routes.rs`, no consent gate — listing only) with an optional allow-listed `?backend=` filter. VRAM and the display flag are still not reported (wgpu 0.20 does not expose them; that lands with the `MDC-7` upgrade). Owner PC pass: confirm both the 7900 XT and the RX 580 are listed, and add VRAM + the display flag once MDC-7 is in. Test evidence: [`2026-12-11_033802Z_runtime_a7ce4ed`](../../HistoryTest/runs/2026-12-11_033802Z_runtime_a7ce4ed/RUN.md). |
| `MDC-7` | **Upgrade `wgpu` 0.20 → current** in `nexus-ternary-kernels` and `nexus-runtime`, keeping every `gpu_safety` rule; re-check OSV/RustSec; use new features (subgroups, f16) only behind capability checks. | All GPU unit tests; owner PC parity run on both GPUs; `cargo audit` / OSV result in `docs/SECURITY-LOG.md`. | `[~]` built 2026-12-11 (this PR): both crates move to `wgpu 30.0.2` and `naga 30.0.2` — the same versions cubecl already locks, so the upgrade adds **no new crate or transitive supply chain** to Cargo.lock. The migration is the API surface: `XxxDescriptor { … }` struct literals → `::new(…)`, `request_device` becomes single-argument (no trace path), `DeviceDescriptor` gains `experimental_features`/`memory_hints`/`trace` (all explicit, GS-5: no features, performance memory hint, `Trace::Off`), `entry_point` becomes `Option<&str>`, `ComputePipelineDescriptor` gains `cache: None`, `ShaderSource` stays (wgpu 30 still exposes that alias), `device.poll(Maintain::Poll)` → `PollType::Poll`, `RequestAdapterOptions` gains `apply_limit_buckets: true` (GS-6 trusted code; `force_fallback_adapter: false` still keeps software rasterizers out), and `request_adapter`/`enumerate_adapters` became async (`Result`/Future instead of `Option`), so `gpu_safety::enumerate_adapters` is bridged on a current-thread runtime and `gpu_safety::wait_for_map` still polls with a 1 500 ms deadline. Every `gpu_safety` rule GS-1..GS-6 is unchanged. Test evidence: the `wgsl_validate` sentinel needed a fix — `signed` is not reserved in current WGSL, so the regression test now uses `var` as the invalid identifier (the pre-fix kernel bug still cannot compile). `cargo test -p nexus-ternary-kernels`: 66 lib + 2 WGSL tests pass; `cargo test -p nexus-runtime --lib`: 1158 passed / 0 failed. `cargo audit` (2026-12-11, advisory DB 1640 entries): **no wgpu/naga findings**; the two vulnerabilities are `p521 0.14.0` (RUSTSEC-2026-0662, fixed in 0.14.1) and `rsa 0.9.10` (RUSTSEC-2023-0071 Marvin attack, fixed in 0.10.0 — both reachable only via crypto paths that do not run in the runtime; see SECURITY-LOG). Owner-consented bounded GPU parity on the visible AMD Radeon RX 7900 XT (Vulkan, DiscreteGpu): `prepared_q8_reuses_resources_for_distinct_inputs` **PASS** (1 passed, 0.31 s, CPU vs GPU abs err <= 1e-3 across 4 input factors; no display glitch reported) — evidence [`2026-12-11_051741Z_runtime_77acc30`](../../HistoryTest/runs/2026-12-11_051741Z_runtime_77acc30/RUN.md). Remaining: RX 580 parity still blocked by the known Vulkan driver fault (MDC-19), so the "both GPUs" acceptance is not closed; the 7900 XT half is evidenced. **2026-12-11 re-run (owner-authorized bounded GPU execution, this session):** `prepared_q8_reuses_resources_for_distinct_inputs` PASS again (1 passed, 0 failed, 0.21 s) on the real WGPU hardware adapter; `gpu_safety` tests 4/4 pass; full `nexus-ternary-kernels` lib 66 passed / 0 failed / 1 ignored. No display glitch reported. Evidence: [`2026-12-11_094058Z_runtime_f36b4e5`](../../HistoryTest/runs/2026-12-11_094058Z_runtime_f36b4e5/RUN.md). |
| `MDC-8` | **Whole model on one GPU (`wgpu`)**: run every layer of a Q8_0 / Q4 text model on one GPU in bounded submissions, KV cache in VRAM, cancellable, CPU fallback only by the person's choice. | Real model on the 7900 XT: parity with CPU logits within tolerance, tok/s vs CPU, no TDR, archived. | `[ ]` |
| `MDC-9` | **Placement planner for N devices**: replaces the single 512 MiB budget with per-device budgets from measured VRAM and throughput; chooses pipeline (layers), expert placement (MoE), replicas (batching) or CPU+GPU split; explains its choice. Uses `nns_moe` / `neuro_elastic` expert heat to put hot experts on the fastest GPU. | Planner unit tests with mixed fixtures (7900 XT + RX 580, 2x 24 GB, 4x 80 GB, CPU only); owner PC run splitting one model over both GPUs vs each alone, archived. | `[~]` built 2026-12-11 (2 PRs): `crates/nexus-runtime/src/placement.rs` (pure planning, no device created) with `plan_placement(devices, model, ram_budget_bytes) -> PlacementPlan`: it refuses `is_display` devices and ineligible devices (MDC-SR-4), picks whole-model-on-one-GPU when a single device's reported budget holds the model, otherwise pipelines contiguous layer runs across the non-CPU devices in throughput order, and finally splits GPU+ CPU+GPU/CPU-only with explicit rationale strings and a `refused` list. It reproduces the 7900 XT + RX 580 mixed fixture (20 GiB + 8 GiB vs a 40 GiB model → both GPUs used, remainder on CPU), the 2×24 GB and 4×80 GB fixtures, CPU-only, saturation (`u64::MAX` sizes) and the empty-model cases: **12 tests pass** (`cargo test -p nexus-runtime --lib placement`). **2026-12-11 wiring follow-up (PR 2):** `TierPlan` (in `crates/nexus-runtime/src/hardware.rs`) now carries `placement: Option<placement::PlacementPlan>`, and `TierPlanner::plan()` computes it from declared device facts via `plan_placement_for()`: same manifest tensor-size map as the legacy residency map (no double counting), saturating arithmetic, and per-layer MoE active bytes = routed top-k experts + always-on tensors. Candidates are the CPU (RAM budget) plus the probed WGPU adapter when `wgpu_available` (conservative 512 MiB default until MDC-6 inventory VRAM is wired). Two new unit tests pass (`tier_plan_includes_mdc9_placement_plan_cpu_only`, `tier_plan_includes_mdc9_placement_plan_gpu_candidate`): 16 tests total in the placement/tier filter. It still does NOT feed the engine's per-layer execution (engine still uses the legacy `assignments`/512 MiB path). **2026-12-11 helper follow-up (PR 3):** two more pure planning helpers landed in `placement.rs` — `plan_expert_placement(devices, expert_bytes, expert_heat)` (hottest-expert-first, to the fastest eligible non-display GPU with remaining budget, CPU pinned/streamed overflow, non-finite heat sorts last) and `plan_replicas(devices, model_bytes, primary_device_id, max_replicas)` (a whole-model replica only on a non-primary, eligible, non-display device whose budget holds the whole model; 5 new unit tests). Both are planning-only: no device created, no GPU work, MDC-SR-4 respected, saturating arithmetic (CWE-190). Remaining: consume `PlacementPlan` in the execution/routing path and the desktop Devices panel (MDC-16) so its plan is shown; owner PC run splitting one model over both GPUs vs each alone, archived. **2026-12-11 execution wiring (MDC-9 core, advisory-only):** `NexusEngine` gained read-only accessors — `placement_plan()` returns the advisory `PlacementPlan` computed from the same manifest/device facts as the tier plan, and `placement_routing_report()` returns a [`PlacementRoutingReport`] (`placement.rs`) that lists planned GPU/CPU device ids and layer counts, always with `execution_consumed = false`. `PlacementRoutingReport::from_plan` is the planning-to-execution handoff surface: it is built by pure counting over `plan.assignments` and never mutates or re-routes anything. The CLI run report now includes `placement_plan` and `placement_routing`. The legacy `tier_plan.assignments` and the single-tensor `gpu_q8` execution path remain authoritative; no device is created and no GPU work runs in this change. Still remaining: a parity-gated, owner-consented multi-device executor that actually routes by this plan, and the desktop Devices panel (MDC-16) that surfaces it; owner PC run splitting one model over both GPUs vs each alone, archived. **2026-12-11 inspect follow-up:** `GET /v1/nexus/models/inspect` (nxm-v2, dbrt, nexus-v1) now returns `placement_routing` (the advisory `PlacementRoutingReport`) alongside `tier_plan`, so desktop/clients see the handoff surface without recomputing; no device created and no routing change. **2026-12-11 placement endpoint:** `GET /v1/nexus/gpu/placement` returns the read-only device inventory plus each mounted engine's advisory `PlacementRoutingReport` (`execution_consumed:false`, planning-only, no device created). **2026-12-11 execution scaffolding (advisory, deny-by-default):** added `placement_executor.rs` (`ExecutionGate` default false: owner consent + parity proof + MDC-D5 per-device safety approval; `ExecutionRoutingPlan` per-layer decisions + contiguous `DeviceExecutionGroup` handoff groups for a future per-device executor). GPU-resident layers are `BlockedByGate` (even an open gate stays scaffolding-only); `execution_consumed` is always false; no device created, no tensor upload. Surfaced as `placement_execution` in `/v1/nexus/gpu/placement`, model inspect, and `run --json`. Evidence: [`2026-12-11_101439Z_runtime_5005d38`](../../HistoryTest/runs/2026-12-11_101439Z_runtime_5005d38/RUN.md) (27 pass); [`2026-12-11_104435Z_runtime_ec3811b`](../../HistoryTest/runs/2026-12-11_104435Z_runtime_ec3811b/RUN.md) (28 pass, adds device-group coverage); [`2026-12-11_211643Z_runtime_6457b11`](../../HistoryTest/runs/2026-12-11_211643Z_runtime_6457b11/RUN.md) (30 pass, adds `from_report` compatibility surface). |
| `MDC-10` | **CUDA backend** in Rust: our kernels through `cubecl-cuda` (if `MDC-19` says go), cuBLAS GEMM through `cudarc`, streams; candle media models with `cuda` on. Separate build (`MDC-D3`). | NVIDIA run (needs hardware, `MDC-18`): parity and tok/s vs `wgpu` on the same GPU, archived. | `[ ]` |
| `MDC-11` | **ROCm/HIP backend** in Rust through `cubecl-hip` (if `MDC-19` says go); Linux first (ROCm on Windows has narrower GPU support; check AMD's current support matrix at build time). | Run on an AMD GPU with ROCm support (the 7900 XT is in the RDNA3 family; verify against the matrix): parity and tok/s vs `wgpu`, archived. | `[ ]` |
| `MDC-12` | **Metal backend** through candle's `metal` feature for media models and own Metal kernels for `.nxm` text. Separate macOS build. | Apple Silicon run (needs hardware): parity and tok/s vs `wgpu` Metal, archived. | `[ ]` |
| `MDC-13` | **NPUs and Windows ML** through `ort` (Rust wrapper for ONNX Runtime) with DirectML, OpenVINO, QNN or Core ML execution providers, once `ort` 2.0 is stable (section 3.5). | One NPU run archived per available device; honest "not available" for the rest. | `[ ]` waits for a stable `ort` |
| `MDC-14` | **Multi-GPU tensor split** for one matrix across GPUs on CUDA (NCCL) and ROCm (RCCL) only; `wgpu` keeps pipeline/expert splits. | Two-GPU run with all-reduce, parity, speed vs pipeline split, archived. | `[ ]` |
| `MDC-15` | **GPU farms**: pipeline stages and expert hosts on paired machines over the swarm transport (`MDC-D7`, `MDC-SR-7`); stage placement from measured link latency and bandwidth; stage failure moves the slice back to a local device or the CPU. | Two-node loopback lab in the cloud (CPU stages), then two real machines; tokens identical to single-machine; throughput and failure-recovery archived. | `[~]` planner & verifier built 2026-12-25 (`crates/nexus-runtime/src/farm_placement.rs`: paired-only `MDC-D7` gate, link RTT/bandwidth vs local cost placement, memory budget cap, `MDC-SR-7` deterministic spot-check & NaN/drift rejection, local failover helper; unit tests pass). It is a library: the swarm does not use it and no stage is placed by it yet. Open: connecting it to the swarm transport, the two-node loopback lab and the two-machine benchmark |
| `MDC-16` | **Desktop: Devices panel** on the Hardware page: every CPU node and GPU with role, VRAM, display badge, consent checkbox per device, per-device limits, parity status, and the planner's explanation. Toggles that are safeguards (display GPU, thermal stop, per-device caps) appear on the existing **Safeguards** page, coordinated with the sibling thread that owns safeguards. | Real-window click-through on the owner's PC with both GPUs; parity fixtures for the new methods. | `[~]` read-only Devices & placement card built 2026-12-25 (`claude-ui/src/views/RuntimeGpu.tsx`, `gpuInventory`/`gpuPlacement` in `claude-rust/core/src/{methods,endpoints}.rs` & `claude-ui`, parity fixtures regenerated); per-device consent/safeguard toggles and owner PC click-through with both GPUs remain |
| `MDC-17` | **Research: data-centre accelerators** (TPU, Inferentia/Trainium, Gaudi) and very large RAM (huge pages, CXL memory tiers): what each would need, through which alternative engine, and whether any user needs it. | A dated research page with sources; no code. | `[ ]` |
| `MDC-19` | **CubeCL spike**: port the Q8_0 matvec and one attention kernel to CubeCL; run them through `cubecl-wgpu` on both owner GPUs (under `gpu_safety` rules: bounded submissions, deadline, consent) and through `cubecl-hip` on Linux if a ROCm machine is available; compare parity and speed with our WGSL kernels; check how CubeCL's runtime creates devices and waits, so it can follow the GPU safety rules. Go / no-go recorded as decision `MDC-D9`. | Parity within tolerance; speed table; written go/no-go; owner PC run archived. | `[~]` 2026-12-02: crate `nexus-gpu-backends` built; RX 7900 XT passes on Vulkan and DX12 (DX12 fastest); RX 580 blocked by a Vulkan driver fault; go/no-go waits on the 580 |
| `MDC-18` | **Test hardware gaps**: list what is needed for CUDA, Apple, NUMA and NPU evidence (for example a short rented GPU or multi-socket cloud instance), with cost, and ask the owner. | A decision card answered by the owner. | `[~]` decision card written 2026-12-11: [MDC-18-HARDWARE-GAPS.md](MDC-18-HARDWARE-GAPS.md) lists each gap (7900 XT consented parity run, RX 580 Vulkan fault, NVIDIA CUDA, AMD ROCm, Apple Metal, NUMA multi-socket, >64-CPU Windows, NPU, two healthy GPUs) with the minimum evidence and a lowest-cost path. No rentals/purchases made; owner decision still required. |

---

## 8. Benchmarks this plan will produce

Each row is run with the sweep benchmark harness (`sweep_exec.rs`) and the same prompts and model files on every
device, and archived. Metrics: time to first token, tokens per second (prefill and decode separately), peak RAM and
VRAM, bytes read from disk, CPU and GPU utilisation, and energy where the platform reports it (Linux RAPL, NVML,
ROCm SMI, Windows power counters). Energy and drive-wear columns follow the format the sibling benchmark thread
defines.

| Comparison | Answers |
|---|---|
| CPU 1..N threads, flat vs NUMA pools (`MDC-2`, `MDC-3`) | How much of a big CPU we leave idle today. |
| CPU vs one GPU per backend (`MDC-8`, `MDC-10`..`MDC-12`) | Whether a vendor backend is worth its build and install cost on each make. |
| One GPU vs two GPUs, pipeline vs expert vs tensor split (`MDC-9`, `MDC-14`) | When multi-GPU pays off, including mixed GPUs like 7900 XT + RX 580. |
| Local vs farm stages (`MDC-15`) | Network cost per token and when a farm is faster than streaming from disk. |
| Our WGSL kernels vs CubeCL kernels on the same GPU (`MDC-19`) | Whether CubeCL is fast and safe enough to become our GPU kernel layer. |
| Native engine vs alternative engines ([`ALR-8`](ALTERNATIVE-RUNTIMES-PLAN.md), deferred) | Only if the owner restarts the ALR plan. |

---

## 9. Limitations and known risks

- Multi-GPU work multiplies the display-freeze risk; `MDC-5` must land and be proven on the owner's PC before any
  split runs, and the display GPU stays out by default.
- Mixed GPUs are only as fast as the planner's throughput estimate; a bad estimate can be slower than one GPU. The
  planner must measure, not guess, and show the person its numbers.
- CubeCL and Burn are pre-1.0 and move fast; pin exact versions, re-check OSV on every bump, and keep our own WGSL kernels until `MDC-19` passes on both owner GPUs.
- Vendor stacks (CUDA, ROCm, oneAPI) are large, change often and carry their own advisories; each optional build needs
  its own CVE check and SBOM.
- Without NVIDIA, Apple or NUMA hardware these rows cannot be verified; they stay "not started" or "partial", never
  "done" on unit tests alone (`MDC-18`).
- GPU farms send activations between machines; even between paired machines this is sensitive data (`MDC-SR-7`).
