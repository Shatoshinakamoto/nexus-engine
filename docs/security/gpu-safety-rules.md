# GPU safety rules (standing, for all GPU code)

*Owner rule, 2026-12-01: "code safe practices like this should be took and precaution should always be planned for this
any other potential things in the future especially when working with gpu we need to make sure we are not interrupting
its main threads causing display errors or issues for end users". Background and the audit:
[`docs/features/gpu-safety.md`](../features/gpu-safety.md).*

Every change that touches a GPU (WGPU, Vulkan, DX12, Metal, CUDA, ROCm, OpenGL, WebGPU in a page, or a third-party
library that does) must follow these rules. Reviewers reject code that breaks one without a written, owner-approved
exception in `docs/SECURITY-LOG.md`.

1. **Assume the GPU draws the screen.** On most computers it does, and the APIs cannot tell reliably. Never run GPU
   work in the background or at startup without the person's yes (desktop: a sensitive action with a native
   confirmation; command line: a command whose name says it uses the GPU). Listing adapters is fine; creating a device
   is GPU work.
2. **Use the shared helpers.** Get instances and adapters only from `nexus_ternary_kernels::gpu_safety`
   (`instance()`, `enumerate_adapters()`); never `wgpu::Instance::default()` or `Backends::all()`. No OpenGL backend.
3. **Bound every GPU job.** Each submission must finish far below the Windows TDR limit (2 s) on a small integrated GPU:
   check its size with `gpu_safety::check_submission()` (or an equally strict cap for other kernels) and split larger
   work into several submissions with a wait between them.
4. **Never wait forever.** Use `gpu_safety::wait_for_map()` (deadline below 2 s), never `Maintain::Wait` or a blocking
   wait without a deadline. On timeout, report it and drop the device.
5. **One NEXUS GPU job at a time.** Hold `gpu_safety::lock()` from device creation to the last readback.
6. **Minimal devices.** `gpu_safety::device_limits()`, no optional features, no debug or validation layers in shipped
   code; hardware adapters only (`is_hardware`).
7. **Cancel and fail safe.** Long GPU work runs as a cancellable task, checks the stop flag between submissions, and on
   any GPU error stops (no automatic retry loop on the GPU).
8. **Warn honestly.** User-facing text says the GPU may draw the screen, what NEXUS does to protect it, and that some
   drivers flicker.
9. **Test it.** Unit tests for caps and timeouts; the real-window click-through covers the GPU page; any change to GPU
   paths gets a run on the owner's Windows PC (A: drive) before merge, archived in `HistoryTest/`.

Standards: NIST SP 800-53 SC-5 and CM-7, AC-3 (consent), AU-2 (audited confirmation); CWE-400, CWE-835, CWE-662,
CWE-755.
