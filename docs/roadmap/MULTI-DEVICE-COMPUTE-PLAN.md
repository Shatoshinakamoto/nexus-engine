# Multi-GPU, GPU farms, multi-socket CPUs, large RAM and GPU backends: plan and tasks

Started 2026-12-02 at the owner's request: "plan also and state we need to plan to include more gpu capability
supports as well like some people have gpu farms or array of gpus setup [...] support for running models on more then
one gpu and potentially supporting machines that have more then one gpu connected to it and properly utilizing it and
same with cpu, and ram". The same message raised a concern that the engine relies on `wgpu`, "which is experimental
[and] doesn't support bare metal gpus and few other gpus". Section 3 answers that concern with what the code and the
crate actually show.

Companion plan: [alternative language runtimes and engines](ALTERNATIVE-RUNTIMES-PLAN.md) (`ALR-*`). Several GPU
backends below are reached most cheaply through an alternative engine, so the two plans share decisions.

Ids in this plan: tasks `MDC-<n>` (`MDC-0`..`MDC-18`), goals `MDC-G<n>`, decisions `MDC-D<n>`, security rules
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
| NPUs: Intel NPU, AMD XDNA, Qualcomm Hexagon, Apple Neural Engine | Not GPUs; reached only through vendor stacks (OpenVINO, Ryzen AI / Vitis, QNN, Core ML), mostly via ONNX Runtime execution providers. | `MDC-13`, through the ONNX Runtime engine of [`ALR-5`](ALTERNATIVE-RUNTIMES-PLAN.md). |
| Data-centre accelerators: Google TPU, AWS Inferentia/Trainium, Intel Gaudi | Own compilers and runtimes (XLA, Neuron, SynapseAI), no Vulkan. | Only through an alternative engine (`ALR-*`); research row `MDC-17`. |
| Multi-GPU features: NVLink / Infinity Fabric peer copies, MIG partitions | Not exposed. | CUDA / ROCm backends (`MDC-10`, `MDC-11`). |
| Browsers / WebGPU in a page | Out of NEXUS's scope; not a target. | none |

### 3.4 Recommendation (`MDC-D1`, taken)

Keep `wgpu` as the **portable baseline** (any Vulkan, D3D12 or Metal GPU, any vendor, no SDK to install), upgrade it
to a current release, and add **vendor backends behind one compute interface**, each optional and feature-gated:

```mermaid
flowchart LR
  P[Placement planner MDC-6] --> I[Compute backend interface MDC-4]
  I --> CPU[CPU: own kernels + NUMA pools]
  I --> W[wgpu: Vulkan / D3D12 / Metal, portable]
  I --> CU[CUDA: cudarc / candle cuda]
  I --> MT[Metal: candle metal]
  I --> HIP[ROCm/HIP: C ABI kernel plugin ALR-6]
  I --> SY[SYCL / oneAPI: C ABI kernel plugin ALR-6]
  I --> ENG[Out-of-process engines ALR-1: PyTorch, ONNX Runtime EPs, vLLM]
```

Order (cheapest proven coverage first): CPU scaling → `wgpu` upgrade and whole-model GPU on one device → CUDA and
Metal through candle's existing Rust backends (no new language) → ROCm/HIP and SYCL through the C ABI kernel plugin of
the companion plan → NPUs and accelerators through out-of-process engines. The default installer stays
CPU + `wgpu`; CUDA, ROCm and oneAPI builds are separate optional downloads (`MDC-D3`) so the main binary does not ship
vendor runtimes and their licences.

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
| `MDC-D1` | Replace `wgpu`? | **No: keep it as the portable baseline, upgrade it, add vendor backends beside it.** | It is the only path that reaches AMD, NVIDIA, Intel and Apple GPUs with no SDK; vendor backends give speed where installed. |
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
| `MDC-SR-4` | Vendor backends and kernel plugins are loaded only from signed NEXUS builds or signed plugin files, never from a path in a request. Native libraries are found by fixed system names, not the current directory (DLL search-order hijacking). | CWE-427, CWE-114, SSDF PS.2 |
| `MDC-SR-5` | Each device's output is checked against the CPU reference on a short parity probe before it joins a pool; a device that fails (like the RX 580 on 2026-12-01) is refused, not silently used. | NIST SI-7, CWE-682 |
| `MDC-SR-6` | Thermal, power and memory limits per device are read where available; crossing them stops new submissions and reports why. | NIST SC-5 |
| `MDC-SR-7` | Remote (farm) compute uses the swarm's TLS 1.3 sessions with pinned peer keys; results from a remote device are spot-checked against a local recomputation at a configurable rate. | NIST SC-8, SC-23, SI-7 |
| `MDC-SR-8` | Thread and memory settings are bounded: thread counts capped by the detected logical CPUs, NUMA binding failures fall back to unbound (never abort). Large/huge pages need the OS privilege the person granted; NEXUS never asks for admin rights to enable them. | CWE-400, least privilege (AC-6) |

---

## 7. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `MDC-0` | This plan, the companion runtime plan, index links, changelog. | Docs checks pass. | `[x]` this PR |
| `MDC-1` | **CPU topology probe**: sockets, NUMA nodes, physical vs logical cores, P/E (hybrid) cores, cache sizes, RAM per NUMA node. Linux `/sys/devices/system/{cpu,node}`, Windows `GetLogicalProcessorInformationEx`, macOS `sysctl hw.*`. Add to `HardwareProfile` (new optional fields, old JSON still parses). | Unit tests with recorded sysfs and Windows fixtures; cloud + owner PC values archived. | `[ ]` |
| `MDC-2` | **Lift the 8/16 matvec thread cap**: default from physical cores (minus one for the desktop), allowed range up to the detected logical CPUs; Windows processor groups so a process can use more than 64 logical CPUs. | Same numbers bit for bit; throughput curve 1..N threads on cloud and PC archived; no regression at 8. | `[ ]` |
| `MDC-3` | **NUMA-aware pools**: one worker pool per NUMA node, weights first-touched by the node that reads them, row shards kept on their node; P-cores preferred for decode, E-cores for background work. | 2-socket or multi-node run shows lower remote-memory traffic and higher tok/s than the flat pool (needs NUMA hardware: cloud instance or `MDC-18`). | `[ ]` |
| `MDC-4` | **Compute backend interface** in `nexus-runtime`: one trait for buffers, matvec/matmul, attention and copies, with CPU and `wgpu` implementations first; each backend reports its capabilities (dtypes, max buffer, matrix units). | CPU and `wgpu` pass the same kernel test suite; no behaviour change for existing users. | `[ ]` |
| `MDC-5` | **Per-device GPU safety** (needs owner approval of `MDC-D5`): `gpu_safety` gains a device registry, per-device locks and caps, a global concurrent-device cap, display-GPU detection (DXGI outputs, DRM connectors, macOS main display). Update [GPU safety rules](../security/gpu-safety-rules.md). | Unit tests for locks, caps and deadlines; owner PC run with both GPUs, no display-driver events (Windows Event Log), archived. | `[ ]` blocked on owner approval |
| `MDC-6` | **Device enumeration and inventory** (listing only): every adapter on every allowed backend, VRAM, driver, display flag, PCI address; exposed at a read-only runtime route and the desktop Hardware page. | Owner PC lists both AMD GPUs with correct VRAM and the display flag on the right one. | `[ ]` |
| `MDC-7` | **Upgrade `wgpu` 0.20 → current** in `nexus-ternary-kernels` and `nexus-runtime`, keeping every `gpu_safety` rule; re-check OSV/RustSec; use new features (subgroups, f16) only behind capability checks. | All GPU unit tests; owner PC parity run on both GPUs; `cargo audit` / OSV result in `docs/SECURITY-LOG.md`. | `[ ]` |
| `MDC-8` | **Whole model on one GPU (`wgpu`)**: run every layer of a Q8_0 / Q4 text model on one GPU in bounded submissions, KV cache in VRAM, cancellable, CPU fallback only by the person's choice. | Real model on the 7900 XT: parity with CPU logits within tolerance, tok/s vs CPU, no TDR, archived. | `[ ]` |
| `MDC-9` | **Placement planner for N devices**: replaces the single 512 MiB budget with per-device budgets from measured VRAM and throughput; chooses pipeline (layers), expert placement (MoE), replicas (batching) or CPU+GPU split; explains its choice. Uses `nns_moe` / `neuro_elastic` expert heat to put hot experts on the fastest GPU. | Planner unit tests with mixed fixtures (7900 XT + RX 580, 2x 24 GB, 4x 80 GB, CPU only); owner PC run splitting one model over both GPUs vs each alone, archived. | `[ ]` |
| `MDC-10` | **CUDA backend** through Rust (`cudarc`, already used by candle's `cuda` feature; check its licence and OSV before adding): cuBLAS GEMM, own attention kernel, streams; candle media models with `cuda` on. Separate build (`MDC-D3`). | NVIDIA run (needs hardware, `MDC-18`): parity and tok/s vs `wgpu` on the same GPU, archived. | `[ ]` |
| `MDC-11` | **ROCm/HIP backend** via the C ABI kernel plugin ([`ALR-6`](ALTERNATIVE-RUNTIMES-PLAN.md)) with rocBLAS / hipBLASLt; Linux first (ROCm on Windows has narrower GPU support; check AMD's current support matrix at build time). | Run on an AMD GPU with ROCm support (the 7900 XT is in the RDNA3 family; verify against the matrix): parity and tok/s vs `wgpu`, archived. | `[ ]` |
| `MDC-12` | **Metal backend** through candle's `metal` feature for media models and own Metal kernels for `.nxm` text. Separate macOS build. | Apple Silicon run (needs hardware): parity and tok/s vs `wgpu` Metal, archived. | `[ ]` |
| `MDC-13` | **NPUs and Windows ML** through the ONNX Runtime engine ([`ALR-5`](ALTERNATIVE-RUNTIMES-PLAN.md)) with DirectML, OpenVINO, QNN or Core ML execution providers for the model kinds that export to ONNX (embeddings, classifiers, Whisper). | One NPU run archived per available device; honest "not available" for the rest. | `[ ]` |
| `MDC-14` | **Multi-GPU tensor split** for one matrix across GPUs on CUDA (NCCL) and ROCm (RCCL) only; `wgpu` keeps pipeline/expert splits. | Two-GPU run with all-reduce, parity, speed vs pipeline split, archived. | `[ ]` |
| `MDC-15` | **GPU farms**: pipeline stages and expert hosts on paired machines over the swarm transport (`MDC-D7`, `MDC-SR-7`); stage placement from measured link latency and bandwidth; stage failure moves the slice back to a local device or the CPU. | Two-node loopback lab in the cloud (CPU stages), then two real machines; tokens identical to single-machine; throughput and failure-recovery archived. | `[ ]` |
| `MDC-16` | **Desktop: Devices panel** on the Hardware page: every CPU node and GPU with role, VRAM, display badge, consent checkbox per device, per-device limits, parity status, and the planner's explanation. Toggles that are safeguards (display GPU, thermal stop, per-device caps) appear on the existing **Safeguards** page, coordinated with the sibling thread that owns safeguards. | Real-window click-through on the owner's PC with both GPUs; parity fixtures for the new methods. | `[ ]` |
| `MDC-17` | **Research: data-centre accelerators** (TPU, Inferentia/Trainium, Gaudi) and very large RAM (huge pages, CXL memory tiers): what each would need, through which alternative engine, and whether any user needs it. | A dated research page with sources; no code. | `[ ]` |
| `MDC-18` | **Test hardware gaps**: list what is needed for CUDA, Apple, NUMA and NPU evidence (for example a short rented GPU or multi-socket cloud instance), with cost, and ask the owner. | A decision card answered by the owner. | `[ ]` |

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
| Native engine vs alternative engines on the same device ([`ALR-8`](ALTERNATIVE-RUNTIMES-PLAN.md)) | Which engine and language is fastest per model format and device. |

---

## 9. Limitations and known risks

- Multi-GPU work multiplies the display-freeze risk; `MDC-5` must land and be proven on the owner's PC before any
  split runs, and the display GPU stays out by default.
- Mixed GPUs are only as fast as the planner's throughput estimate; a bad estimate can be slower than one GPU. The
  planner must measure, not guess, and show the person its numbers.
- Vendor stacks (CUDA, ROCm, oneAPI) are large, change often and carry their own advisories; each optional build needs
  its own CVE check and SBOM.
- Without NVIDIA, Apple or NUMA hardware these rows cannot be verified; they stay "not started" or "partial", never
  "done" on unit tests alone (`MDC-18`).
- GPU farms send activations between machines; even between paired machines this is sensitive data (`MDC-SR-7`).
