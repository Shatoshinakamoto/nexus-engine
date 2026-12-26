# GPU safety: NEXUS never stalls the GPU that draws the screen

*Added 2026-12-01 after an owner report: while the NEXUS Desktop GPU check ran on the owner's Windows PC, the display
stopped responding until the test was stopped. Owner rule from the same day: "we need to make sure we are not
interrupting its main threads causing display errors or issues for end users", as a standing precaution for all GPU
work. Code: `crates/nexus-ternary-kernels/src/gpu_safety.rs` (shared helpers), used by `gpu_q8.rs`, `lib.rs`
(`matmul_wgpu*`), `crates/nexus-runtime/src/{gpu_diagnostic,gpu_inference,gpu_model_check,hardware}.rs`,
`server/desktop_task_routes.rs`; desktop: `claude-ui/src/views/RuntimeGpu.tsx`, `claude-rust/core/src/{methods,endpoints,describe}.rs`.*

The standing rules for new GPU code are in [`docs/security/gpu-safety-rules.md`](../security/gpu-safety-rules.md).

## 1. Overview

A desktop GPU usually also draws the screen. On Windows, if one GPU job runs longer than about two seconds, the display
driver resets (Timeout Detection and Recovery, TDR); a program that keeps waiting on a lost or busy device can leave
the screen frozen until the program is killed. The NEXUS GPU check opened **every** WGPU backend (including OpenGL,
which on Windows creates hidden windows and contexts on the display adapter), created devices on every adapter without
asking, waited for results with no deadline (`Maintain::Wait`), and let several GPU jobs overlap.

We could not capture the exact driver event on the PC (the run was stopped at once), so every plausible cause is
closed, not only one.

## 2. How it works

| Id | Safeguard | Where |
|---|---|---|
| GS-1 | Only Vulkan, DX12 (when compiled in) and Metal are opened; OpenGL and browser WebGPU never are. Since 2026-12-20 each backend is listed with its own instance, so a backend that fails to start (or panics in its driver) cannot hide another backend's adapters; `enumerate_with_report()` / `adapter_report()` say what each backend gave. | `gpu_safety::BACKENDS`, `instance()`, `enumerate_adapters()`, `enumerate_with_report()` |
| GS-2 | One NEXUS GPU job at a time in the runtime process: device creation, upload and each matvec hold a process-wide lock. | `gpu_safety::lock()` |
| GS-3 | Each GPU submission is capped at 256 Mi multiply-adds (a 0.5B model's 151 936 × 896 output matrix is 136 Mi), so every job is a few milliseconds to well under 100 ms even on small integrated GPUs, far below the 2 s TDR limit. Bigger matrices are refused with a plain message. | `gpu_safety::check_submission()` |
| GS-4 | Results are polled with a 1.5 s deadline instead of an endless wait; on timeout NEXUS stops, reports it and drops the device, which releases the GPU. | `gpu_safety::wait_for_map()` |
| GS-5 | Devices are requested with downlevel limits (raised only for buffer size and workgroup count), no extra features, no debug or validation layers. | `gpu_safety::device_limits()` |
| GS-6 | Only hardware adapters run work; software rasterizers are listed, never used. | `gpu_safety::is_hardware()` |
| GS-7 | **Consent before GPU work.** WGPU cannot tell which adapter drives the screen, so any GPU work needs the person's yes. Desktop: **List GPUs** (`gpuAdapters`, `GET /v1/nexus/gpu/adapters`) only reads names and creates no device; **Test GPUs** (`gpuCheckStart`) and the offload benchmark (`gpuBenchStart`) are sensitive actions with a native confirmation that says the GPU may draw the screen; the runtime refuses both without `confirmed: true` (428). Command line: typing `nexus-runtime gpu-test`, `gpu-q8-model-test` or `run --gpu-q8-tensor` is the opt-in. | routes, shell tables, `describe.rs` |
| GS-8 | The hardware probe (Runtime overview, model load) only requests an adapter through GS-1; it never creates a device. | `hardware.rs` |

```mermaid
flowchart LR
  A[List GPUs] -->|names only, no device| B[Adapter list]
  C[Test GPUs / Benchmark] --> D{Native confirmation}
  D -->|declined| E[Nothing runs]
  D -->|confirmed: true| F[Runtime task]
  F --> G[GS-2 lock] --> H[GS-3 size cap] --> I[Submit one bounded job] --> J[GS-4 wait max 1.5 s]
  J -->|done| K[Result]
  J -->|timeout| L[Report and drop device]
```

### Audit of every GPU code path (2026-12-01)

| Path | Runs GPU work? | Safeguards now |
|---|---|---|
| `gpu_diagnostic::run_gpu_diagnostic` (desktop Test GPUs, CLI `gpu-test`) | Two tiny kernels per adapter, only with `run_kernels` | GS-1..GS-7 |
| `gpu_inference::GpuQ8Offload` (desktop benchmark, CLI `run --gpu-q8-tensor`, `bench --gpu-q8-tensor`) | One Q8_0 matvec per use of the chosen tensor | GS-1..GS-7 |
| `gpu_model_check` (CLI `gpu-q8-model-test`) | Q8_0 matvecs on chosen adapters | GS-1..GS-6, opt-in by command |
| `QuantizedTernaryMatrix::matmul_wgpu*` (kernel CLI `--backend wgpu`) | One ternary matvec | GS-1..GS-6; `Backend::Auto` never uses the GPU |
| `hardware::probe_wgpu_adapter` (startup, Runtime overview) | No (adapter only) | GS-1, GS-8 |
| `compute_backend` setting (`"wgpu"`) | No: a recorded preference, no dispatch | none needed |
| Desktop web page (`claude-ui`) | No WebGPU or WebGL use | none needed |
| `deprecated/` apps | Not shipped | none |

## 3. How it is secure

- Availability of the user's own display is treated as a security property (NIST SC-5 resource availability,
  CWE-400 uncontrolled resource consumption, CWE-835 endless wait, CWE-662 unsynchronized shared resource).
- Consent before acting on the person's hardware (NIST AC-3, the project's "sensitive action" rule; the native
  confirmation is audited, NIST AU-2).
- Fail safe: a timeout, a driver panic or a lost device ends the job with a short message; nothing falls back to
  running more GPU work (CWE-755).
- Least functionality: no OpenGL backend, no debug layers, no extra device features (NIST CM-7).

Writing code this way does not certify it against these standards; a formal assessment is needed for that.

## 4. How to use it

1. Runtime › GPU › **List GPUs**: names, backends and types; nothing runs on any GPU.
2. **Test GPUs**: read the confirmation (the GPU may draw the screen), then confirm. Each adapter gets two tiny parity
   kernels.
3. The offload benchmark offers only adapters that passed the test, and confirms again before running.
4. Command line: `nexus-runtime gpu-test` (typing it is the opt-in).

## 5. Dependencies

No new dependency: `wgpu` 30.0.2 since MDC-7 (`default-features = false`, `wgsl`, `vulkan`, `dx12`, `metal`). The
listing diagnostic uses `log` 0.4.35 as a test-only dependency; it was already in the lock through wgpu. CVE status unchanged from the last
`cargo audit` of the workspace.

## 6. Limitations and known risks

- WGPU cannot tell which adapter drives the screen, so NEXUS asks before any GPU work instead of guessing.
- For the same reason the placement plan (desktop: Runtime, GPU, "Devices & placement plan";
  `GET /v1/nexus/gpu/placement`) counts every adapter as one that draws the screen and gives it no layers. Until a
  caller can prove that an adapter drives no screen, the plan keeps every layer on the CPU. The plan is only shown; no
  model is moved by it.
- A timeout on the CPU side cannot cancel a job already on the GPU; GS-3 keeps every job short so that never matters
  in practice.
- Some drivers may still flicker when a new device is created; the confirmation says so.
- Re-verified on the owner's Windows PC on 2026-12-01 (see Test evidence): no display-driver events. One older adapter
  (an RX 580) fails the strict parity check and is therefore never offered for the benchmark; the cause is not
  investigated yet.

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| `confirm the GPU test first (confirmed: true)` | The runtime got a GPU test without the desktop's confirmation. |
| `the GPU did not finish within 1500 ms; NEXUS stopped waiting and released it` | The GPU was busy or reset; try again later, close games or video tools. |
| `... the GPU safety cap is 256 M ...` | The chosen matrix is too large for one bounded GPU job; pick a smaller one. |
| `GPU work runs only on hardware adapters` | A software rasterizer was chosen. |
| `no hardware GPU adapter ...; listed: Vulkan: ...; DX12: ...; Metal: ...` | No backend exposed a discrete, integrated or virtual GPU. The `listed:` part says per backend which adapters it gave (with type and driver), that it gave none (the backend did not start, or wgpu hid the adapter), that the driver panicked, or that the backend is not in this build. Run the listing-only diagnostic below for wgpu's own reasons. |

**Listing-only diagnostic (FM-PC-GPU-0).** `cargo test -p nexus-ternary-kernels --lib gpu_safety::tests::gpu_list_adapters -- --ignored --nocapture`
prints every adapter of every primary backend (backend, name, type, vendor/device id, driver) and wgpu-core/wgpu-hal debug
lines such as `failed to create Dx12 backend` or `hiding adapter`. It creates no device, so it needs no GPU consent and is
safe on the GPU that draws the screen. It fails when no hardware adapter is listed.

## 8. Test evidence

- [`2026-12-01_105316Z_gpu-safety_9fd5094`](../../HistoryTest/runs/2026-12-01_105316Z_gpu-safety_9fd5094/RUN.md): kernels 44 + 2, runtime GPU unit tests, desktop task routes (listing runs no kernel, 428 without confirmation), runtime integration 60 passed; the shell part failed to compile (action table sizes).
- [`2026-12-01_105825Z_gpu-safety_586aa5d`](../../HistoryTest/runs/2026-12-01_105825Z_gpu-safety_586aa5d/RUN.md): shell core re-run after the fix, 172 + 13 passed.
- [`2026-12-01_145226Z_desktop-e2e_aaa1e45`](../../HistoryTest/runs/2026-12-01_145226Z_desktop-e2e_aaa1e45/RUN.md): cloud real-window click-through on the GPU-safe code, 14 of 14 (GPU check: listing ran no kernel, the test ran only after the confirmation).
- [`2026-12-01_152501Z_desktop-e2e_90c2060`](../../HistoryTest/runs/2026-12-01_152501Z_desktop-e2e_90c2060/RUN.md): Windows PC click-through on the A: drive, 15 of 15. Test GPUs ran only after the confirmation, the RX 7900 XT passed and its benchmark matched the CPU; the System event log showed no display-driver resets.
- [`2026-12-01_153125Z_desktop-e2e_98dbf75`](../../HistoryTest/runs/2026-12-01_153125Z_desktop-e2e_98dbf75/RUN.md): final cloud click-through after merging main, 15 of 15.
- [`2026-12-20_075425Z_gpu-safety_60d6a97`](../../HistoryTest/runs/2026-12-20_075425Z_gpu-safety_60d6a97/RUN.md): per-backend adapter listing (FM-PC-GPU-1/2 fix): kernels 68 passed, runtime GPU lib tests 7 passed, GPU cell binary builds (35 ignored), Windows (`x86_64-pc-windows-gnu`) type-check of the DX12 path, and the listing diagnostic on Mesa lavapipe (listed as `Cpu, not used: GS-6`; fails as expected with no hardware GPU in the cloud). The PC rerun confirms the fix.
