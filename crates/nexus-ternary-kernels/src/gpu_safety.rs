//! File: crates/nexus-ternary-kernels/src/gpu_safety.rs
//! Purpose: shared safeguards for every NEXUS GPU (WGPU) code path, added 2026-12-01 after the owner saw the Windows
//!          display stop responding while the desktop's GPU check ran (owner rule: GPU work must never interrupt the
//!          GPU's main work for the screen). Every WGPU caller in the workspace uses these helpers.
//! Inputs: WGPU adapters, devices and map-callback receivers from the callers in `gpu_q8.rs`, `lib.rs` and
//!         `nexus-runtime` (`gpu_diagnostic.rs`, `gpu_inference.rs`, `hardware.rs`).
//! Outputs: a WGPU instance limited to the primary backends, a process-wide GPU lock, bounded waits, size caps.
//! Security / safety controls (see docs/features/gpu-safety.md):
//!  - GS-1 primary backends only (Vulkan, DX12, Metal): the OpenGL backend is never opened, because on Windows it
//!    creates hidden windows and WGL contexts on the display adapter (CWE-400, availability of the user's display).
//!  - GS-2 one NEXUS GPU job at a time in this process (`lock`), so diagnostics, benchmarks and offload never stack
//!    work on the GPU that also draws the screen (CWE-400, CWE-662).
//!  - GS-3 bounded submissions: one dispatch may do at most `MAX_SUBMISSION_MACS` multiply-adds, which keeps every GPU
//!    job far below the Windows display-driver timeout (TDR, 2 s by default) even on small integrated GPUs (CWE-400).
//!  - GS-4 bounded waits: results are polled with a deadline (`wait_for_map`) instead of waiting forever, so a hung or
//!    reset device is released instead of being held until someone kills the process (CWE-835, CWE-400).
//!  - GS-5 low-power device request limits (`device_limits`), no extra features, no debug or validation layers.
//!  - GS-6 hardware adapters only: software rasterizers are reported but never used (`is_hardware`).
//!    Dependencies: `wgpu` (already a dependency of this crate), the standard library.

use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// GS-1: the only backends NEXUS opens: Vulkan, DX12 (when compiled in) and Metal. OpenGL and browser WebGPU are
/// excluded on purpose.
pub const BACKENDS: wgpu::Backends = wgpu::Backends::VULKAN
    .union(wgpu::Backends::DX12)
    .union(wgpu::Backends::METAL);

/// GS-3: the most multiply-adds one GPU submission may do (256 Mi). A Q8_0 matvec of 151 936 x 896 (a 0.5B model's
/// output matrix) is about 136 Mi; even a slow integrated GPU finishes 256 Mi in well under 100 ms.
pub const MAX_SUBMISSION_MACS: u64 = 256 << 20;

/// GS-4: how long the CPU waits for one submission before giving up and releasing the device. Shorter than the
/// Windows TDR delay (2 s), so NEXUS stops waiting before the driver would reset the display.
pub const SUBMISSION_TIMEOUT: Duration = Duration::from_millis(1_500);

/// A WGPU instance that opens only the primary backends, without debug or validation layers (GS-1, GS-5).
///
/// @returns a new instance; callers keep it only as long as they need the adapters it lists.
pub fn instance() -> wgpu::Instance {
    // SECURITY (GS-1, GS-5): primary backends only (Vulkan/DX12/Metal, never GL), no debug/validation flags.
    // MDC-7 (wgpu 0.20 -> 30): `InstanceDescriptor` no longer implements `Default`; build from the documented
    // constructor and set only the fields we need so no other backend or flag is enabled implicitly.
    let mut desc = wgpu::InstanceDescriptor::new_without_display_handle();
    desc.backends = BACKENDS;
    desc.flags = wgpu::InstanceFlags::empty();
    wgpu::Instance::new(desc)
}

/// Lists the adapters of the primary backends. Panics inside a driver are caught and reported as an error.
pub fn enumerate_adapters() -> Result<Vec<wgpu::Adapter>, String> {
    // MDC-7 (wgpu 30): `enumerate_adapters` returns a Future (not the Vec directly). List the adapters on a
    // current-thread runtime so this function stays synchronous and never pulls in a tokio dependency. No device
    // is created (MDC-SR-1). Panics inside the driver are caught and reported as an error.
    match std::panic::catch_unwind(instance) {
        Ok(inst) => Ok(pollster::block_on(inst.enumerate_adapters(BACKENDS))),
        Err(_) => Err("WGPU adapter enumeration panicked".to_string()),
    }
}

/// GS-6: true for a real GPU (discrete, integrated or virtual); software rasterizers and unknown types are false.
pub fn is_hardware(info: &wgpu::AdapterInfo) -> bool {
    matches!(
        info.device_type,
        wgpu::DeviceType::DiscreteGpu
            | wgpu::DeviceType::IntegratedGpu
            | wgpu::DeviceType::VirtualGpu
    )
}

/// GS-2: the process-wide GPU lock. Hold the guard for the whole GPU job (device creation to readback).
///
/// A poisoned lock (a panic while held) is recovered: the guard protects no data, only the GPU's time.
pub fn lock() -> MutexGuard<'static, ()> {
    static GPU: OnceLock<Mutex<()>> = OnceLock::new();
    let m = GPU.get_or_init(|| Mutex::new(()));
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// GS-3: refuses a submission that would do more than `MAX_SUBMISSION_MACS` multiply-adds.
///
/// @param rows output rows of the matvec; @param cols input length.
/// @returns `Ok(())` or a plain-language refusal.
pub fn check_submission(rows: usize, cols: usize) -> Result<(), String> {
    let macs = (rows as u64).saturating_mul(cols as u64);
    if macs > MAX_SUBMISSION_MACS {
        return Err(format!(
            "this matrix needs {} M multiply-adds in one GPU job; the GPU safety cap is {} M so the screen is never \
             starved (choose a smaller matrix)",
            macs >> 20,
            MAX_SUBMISSION_MACS >> 20
        ));
    }
    Ok(())
}

/// GS-5: device limits for NEXUS compute: the downlevel defaults raised only to what the adapter offers for buffer
/// sizes and workgroup counts, so large-but-capped matrices still fit.
pub fn device_limits(adapter: &wgpu::Adapter) -> wgpu::Limits {
    let a = adapter.limits();
    wgpu::Limits {
        max_buffer_size: a.max_buffer_size,
        max_storage_buffer_binding_size: a.max_storage_buffer_binding_size,
        max_compute_workgroups_per_dimension: a.max_compute_workgroups_per_dimension,
        ..wgpu::Limits::downlevel_defaults()
    }
}

/// GS-4: waits for a `map_async` callback with a deadline instead of a blocking wait.
///
/// @param device the device the buffer belongs to; @param receiver the callback's channel; @param timeout the deadline.
/// @returns the callback's result, or an error when the deadline passes (the caller then drops the device, which
///          releases the GPU instead of holding it).
pub fn wait_for_map(
    device: &wgpu::Device,
    receiver: &std::sync::mpsc::Receiver<Result<(), wgpu::BufferAsyncError>>,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        // SECURITY (GS-4): non-blocking poll — the GPU keeps its own schedule and this thread never blocks inside the
        // driver. MDC-7 (wgpu 30): `Maintain::Poll` became `PollType::Poll`.
        let _ = device.poll(wgpu::PollType::Poll);
        match receiver.try_recv() {
            Ok(r) => return r.map_err(|e| format!("GPU readback failed: {e}")),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err("GPU readback channel closed".into())
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "the GPU did not finish within {} ms; NEXUS stopped waiting and released it",
                timeout.as_millis()
            ));
        }
        std::thread::sleep(Duration::from_micros(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opengl_is_never_opened() {
        assert!(!BACKENDS.contains(wgpu::Backends::GL));
        assert!(!BACKENDS.contains(wgpu::Backends::BROWSER_WEBGPU));
    }

    #[test]
    fn submission_cap_refuses_huge_jobs_and_allows_a_small_model_head() {
        assert!(check_submission(151_936, 896).is_ok());
        assert!(check_submission(151_936, 8_192).is_err());
        assert!(check_submission(usize::MAX, usize::MAX).is_err());
    }

    #[test]
    fn the_lock_serializes_and_survives_a_panic() {
        let r = std::thread::spawn(|| {
            let _g = lock();
            panic!("boom");
        })
        .join();
        assert!(r.is_err());
        drop(lock());
    }

    #[test]
    fn the_wait_deadline_is_below_the_windows_display_timeout() {
        assert!(SUBMISSION_TIMEOUT < Duration::from_secs(2));
    }
}
