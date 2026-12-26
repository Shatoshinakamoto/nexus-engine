# Selectable GPU backends (`nexus-gpu-backends`)

*Added 2026-12-02 (roadmap [`MDC-19`, `MDC-4`](../roadmap/MULTI-DEVICE-COMPUTE-PLAN.md)). Owner request the same day:
"Obviously still keep and support rust WGPU just give capability to choose others is all and include support for the
others so later on we don't have to implement them." Code: `crates/nexus-gpu-backends/`. Command:
[`nexus-gpu-bench`](../commands/nexus-gpu-bench.md).*

## 1. Overview

Before this crate every NEXUS GPU kernel ran through one stack: `wgpu` with hand-written WGSL (wgpu 0.20 then, wgpu 30
since the `MDC-7` upgrade). This crate adds a choice of backend behind one interface, all in Rust:

| Backend name | What runs | GPUs it reaches | Build |
|---|---|---|---|
| `wgpu` (default) | The existing WGSL Q8_0 kernel in `nexus-ternary-kernels` (wgpu 30) | Any Vulkan, Direct3D 12 or Metal GPU | Always compiled |
| `cubecl-wgpu` | CubeCL kernels over wgpu 30 | Any Vulkan, Direct3D 12 or Metal GPU (AMD, NVIDIA, Intel, Apple) | Feature `cubecl-wgpu` |
| `cubecl-cuda` | The same CubeCL kernels compiled for CUDA | NVIDIA GPUs with the NVIDIA driver | Feature `cubecl-cuda` |
| `cubecl-hip` | The same CubeCL kernels compiled for ROCm HIP | AMD GPUs with a ROCm/HIP runtime | Feature `cubecl-hip` |

Kernels so far: Q8_0 matrix-vector product (all backends) and single-head decode attention (CubeCL backends).

**What the native runtime uses of it today:** the read-only device list. `nexus-runtime` links this crate in every
build and asks it which GPUs each backend sees, for the GPU inventory and the placement plan
(`device_inventory.rs`); that creates no GPU device. No model answer is computed through this crate: the engine's own
GPU offload runs in `gpu_inference.rs`, and the `GpuCompute` adapter in `compute.rs` exists only in a build with the
feature `gpu-backends` and has no caller in the engine. Running a model through it is task `MDC-8`.

## 2. How it works

```mermaid
flowchart LR
  C[Caller: BackendKind + device index] --> L[nexus_gpu_backends]
  L -->|wgpu| W[gpu_q8::PreparedQ8Matvec, wgpu 30 WGSL]
  L -->|cubecl-*| K[worker thread: owns the device]
  K --> CK[CubeCL kernels: q8_matvec, attn_scores, attn_mix]
  CK --> R1[wgpu 30: Vulkan / DX12 / Metal]
  CK --> R2[CUDA]
  CK --> R3[ROCm HIP]
```

- `BackendKind` names the four backends; `NEXUS_GPU_BACKEND` picks one, `wgpu` when unset. An unknown or
  not-compiled name is an error, never a silent switch to another GPU stack.
- `list_devices(kind)` lists adapters (wgpu) or counts devices (CUDA, HIP) without creating a device.
- `GpuQ8::open` uploads a validated `Q8Matrix`; `matvec` runs it. On CubeCL backends the quants are repacked four per
  `i32` and the scales to `f32`, and the kernel recovers each signed byte with an arithmetic shift.
- Every CubeCL device lives on its own worker thread (`worker.rs`). The caller waits for each GPU step with a
  deadline; a step that is late makes the caller stop waiting and abandon that device.

## 3. How it is secure

Threat model: the GPU usually also draws the screen; a long or hung GPU job can freeze the display (Windows TDR, see
[GPU safety](gpu-safety.md)). Model bytes are untrusted. GPU drivers and runtimes are trusted code that may still panic
or hang.

| Control | Rule / standard |
|---|---|
| No GPU work without a request; `nexus-gpu-bench run` needs `--yes-use-gpu`; listing creates no device | GS-1, NIST AC-3 |
| wgpu 30 opened with Vulkan, DX12 and Metal only, no OpenGL, no browser WebGPU, no environment override, no debug or validation flags | GS-2, GS-6, CM-7 |
| Hardware adapters only (software rasterisers refused unless a test passes `allow_software`) | GS-6 |
| Each launch at most 256 Mi multiply-adds; bigger matrices are split by rows; each chunk synced before the next | GS-3, CWE-400 |
| Every wait bounded (1.5 s per submission, 60 s once for the first launch that compiles kernels on the CPU); a late device is abandoned, never retried | GS-4, GS-7, CWE-835 |
| One NEXUS GPU job at a time: the worker holds `gpu_safety::lock()` for its device's life | GS-5, CWE-662 |
| Checked CubeCL launches (bounds-checked indexing), never `launch_unchecked` | CWE-125, CWE-787 |
| Shapes validated with checked arithmetic; 4 GiB matrix and 64 Mi-element attention caps | CWE-20, CWE-190, CWE-770 |
| Panics in drivers or runtimes caught and returned as errors; messages truncated, no backtraces | CWE-755, CWE-209 |
| CubeCL crates optional and off by default; exact pins; CUDA and HIP libraries loaded at run time by fixed names | SSDF PW.4, CWE-427 |

## 4. How to use it

```bash
# Default build: only the existing wgpu backend
cargo build --release -p nexus-gpu-backends
# Add CubeCL over wgpu 30 (no SDK needed)
cargo build --release -p nexus-gpu-backends --features cubecl-wgpu
# Everything (see limitation 1 about the LLVM download)
cargo build --release -p nexus-gpu-backends --features all-backends

nexus-gpu-bench list
nexus-gpu-bench run --yes-use-gpu --backend wgpu,cubecl-wgpu --device-name "7900"
```

From Rust:

```rust
use nexus_gpu_backends::{BackendKind, GpuQ8, OpenOptions, Q8Matrix};
let m = Q8Matrix::new(rows, cols, q8_bytes)?;
let mut gpu = GpuQ8::open(OpenOptions { kind: BackendKind::from_env()?, device_index: 0, allow_software: false }, &m)?;
let y = gpu.matvec(&x)?;
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `cubecl` (+ `cubecl-wgpu`, `cubecl-cuda`, `cubecl-hip`) | =0.11.4, MIT OR Apache-2.0 | Rust GPU kernels compiled per backend | OSV 2026-12-02: no advisories |
| `wgpu` | 30.0.2 (the only version in `Cargo.lock`; through `nexus-ternary-kernels` and cubecl-wgpu) | Device for `wgpu` and `cubecl-wgpu` | OSV 2026-12-02: no advisories |
| `cudarc` | 0.19.x (through cubecl-cuda) | CUDA driver and NVRTC, loaded at run time | OSV 2026-12-02 (0.19.10): no advisories |
| `tracel-llvm-bundler` | 23.1.0-4 (build dependency of cubecl-cuda / cubecl-hip) | Downloads an LLVM bundle at build time | see limitation 1 |
| `pollster` | 0.3 (already in Cargo.lock) | Blocks on wgpu 30 adapter futures | — |

## 6. Limitations and known risks

1. **CUDA and HIP builds download LLVM at build time.** `cubecl-cuda` and `cubecl-hip` pull `cubecl-llvm`, whose
   build script downloads a 45 MB LLVM bundle from the `tracel-ai/tracel-llvm` GitHub release into the user cache
   (`~/.cache/tracel`, then the local data folder; on Windows that is on C:). It checks the archive against a SHA-256
   that comes from the same release, so it protects against corruption, not against a compromised release. These
   features are off by default and must not be used for release builds until the bundle is pinned or vendored
   (accepted risk in [`docs/SECURITY-LOG.md`](../SECURITY-LOG.md)). In the cloud the build was done offline from a
   bundle fetched by hand whose SHA-256 matched the published value.
2. **Not tested on CUDA or ROCm hardware.** The project has no NVIDIA GPU, and ROCm on the owner's Windows PC is not
   installed; both compile and report zero devices safely when the driver is missing (`MDC-18`).
3. The 1.5 s deadline stops NEXUS waiting; it cannot pre-empt a kernel the driver is already running. The per-launch
   cap is what keeps each kernel short.
4. An abandoned worker thread keeps the GPU lock until its driver call returns, so later GPU jobs in the same process
   wait for it. Restarting the process releases everything.
5. **RX 580 on Vulkan does not work on the owner's PC** (device lost before any kernel, both wgpu versions, AMD
   driver 31.x). Use another card or DX12 until it is resolved; see troubleshooting.
6. Kernels are simple (one thread per row / per output) and not yet tuned; they are a correctness and portability
   baseline.

## 7. Troubleshooting

| Message | Meaning / fix |
|---|---|
| `backend cubecl-cuda is not compiled into this build` | Rebuild with `--features cubecl-cuda`. |
| `no device: adapter N is not a hardware GPU` | Pick a hardware adapter from `nexus-gpu-bench list`. |
| `timeout: a GPU submission did not finish within 1500 ms` | The GPU is busy or hung; the device was abandoned. Close other GPU programs and restart NEXUS. |
| `Parent device is lost` / `The device is poisoned` | The driver lost the device before the kernel ran (seen on an RX 580 with an older AMD driver). Update the GPU driver or pick another adapter; NEXUS stops using that device. |
| `failed to run custom build command for tracel-llvm-bundler` | The LLVM download failed (network or TLS proxy); see limitation 1. |

## 8. Test evidence

The owner-PC runs below are from 2026-12-02, when the `wgpu` backend still ran on wgpu 0.20. They say nothing about
that backend on wgpu 30.

- Cloud (no GPU): unit tests 9 of 9 pass with all backends compiled; `list` reports no devices on every backend
  without error; `run` without `--yes-use-gpu` refuses (exit 3). Runs are listed in the changelog entry of 2026-12-02.
- Owner PC (RX 7900 XT, RX 580): see [`MULTI-DEVICE-COMPUTE-PLAN.md`](../roadmap/MULTI-DEVICE-COMPUTE-PLAN.md) `MDC-19`.
- Owner PC, 2026-12-02 (commit `aa2ee2f`): RX 7900 XT on Vulkan (`wgpu`, `cubecl-wgpu`) and on DirectX 12
  (`cubecl-wgpu`) pass every standard case (max relative error 1.7e-6); on DX12 the 32000x4096 matvec takes 1.1 ms
  against 3.6 ms on Vulkan. The RX 580 fails on Vulkan with both backends because its device is lost before any NEXUS
  kernel runs (driver 31.x); the bench now stops that backend cleanly instead of crashing. Runs:
  [`2026-12-02_092958Z_gpu-backends-pc_727b106`](../../HistoryTest/runs/2026-12-02_092958Z_gpu-backends-pc_727b106/RUN.md),
  [`2026-12-02_094811Z_gpu-backends-pc_aa2ee2f`](../../HistoryTest/runs/2026-12-02_094811Z_gpu-backends-pc_aa2ee2f/RUN.md).
