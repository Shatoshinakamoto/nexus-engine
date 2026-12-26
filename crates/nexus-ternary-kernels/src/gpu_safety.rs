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

/// The primary backends tried one at a time by `enumerate_adapters`, in preference order (GS-1).
const BACKEND_ORDER: [(wgpu::Backends, &str); 3] = [
    (wgpu::Backends::VULKAN, "Vulkan"),
    (wgpu::Backends::DX12, "DX12"),
    (wgpu::Backends::METAL, "Metal"),
];

/// A WGPU instance for exactly one primary backend (same flags as `instance`).
fn instance_for(backend: wgpu::Backends) -> wgpu::Instance {
    // SECURITY (GS-1, GS-5): `backend` is always one member of `BACKENDS`; no debug/validation flags.
    let mut desc = wgpu::InstanceDescriptor::new_without_display_handle();
    desc.backends = backend & BACKENDS;
    desc.flags = wgpu::InstanceFlags::empty();
    wgpu::Instance::new(desc)
}

/// What one backend gave during enumeration (used for the plain-language adapter report).
#[derive(Debug, Clone)]
pub struct BackendListing {
    /// Backend name (Vulkan, DX12 or Metal).
    pub backend: &'static str,
    /// False when this build or platform has no such backend (for example Metal on Windows).
    pub compiled: bool,
    /// True when the driver panicked while this backend was listed (the panic is contained).
    pub panicked: bool,
    /// Every adapter the backend exposed, hardware or not.
    pub adapters: Vec<wgpu::AdapterInfo>,
}

/// Lists the adapters of every primary backend, one backend per WGPU instance, plus what each backend gave.
///
/// FM-PC-GPU-1/2 (2026-12-20): after the wgpu 30 move (MDC-7) the owner's Windows PC listed no hardware adapter
/// while `vulkaninfo` showed two discrete GPUs. One instance per backend means a backend that fails to start or
/// panics in its driver can no longer hide the adapters of the others, and the listing says which backend gave what.
/// No device is created (listing adapters is allowed without the owner's yes; MDC-SR-1).
///
/// @returns the adapters (Vulkan first, then DX12, then Metal) and one `BackendListing` per backend.
pub fn enumerate_with_report() -> (Vec<wgpu::Adapter>, Vec<BackendListing>) {
    let compiled = wgpu::Instance::enabled_backend_features();
    let mut all = Vec::new();
    let mut report = Vec::new();
    for (backend, name) in BACKEND_ORDER {
        if !compiled.contains(backend) {
            report.push(BackendListing {
                backend: name,
                compiled: false,
                panicked: false,
                adapters: Vec::new(),
            });
            continue;
        }
        // SECURITY (CWE-248): a driver panic in one backend is caught and reported; the others are still listed.
        // MDC-7 (wgpu 30): `enumerate_adapters` returns a Future; pollster keeps this synchronous without tokio.
        // The adapters keep their instance's context alive, so the instance may be dropped after listing.
        let listed = std::panic::catch_unwind(|| {
            let inst = instance_for(backend);
            pollster::block_on(inst.enumerate_adapters(backend))
        });
        match listed {
            Ok(adapters) => {
                let infos = adapters.iter().map(|a| a.get_info()).collect();
                report.push(BackendListing {
                    backend: name,
                    compiled: true,
                    panicked: false,
                    adapters: infos,
                });
                all.extend(adapters);
            }
            Err(_) => report.push(BackendListing {
                backend: name,
                compiled: true,
                panicked: true,
                adapters: Vec::new(),
            }),
        }
    }
    (all, report)
}

/// Lists the adapters of the primary backends. Panics inside a driver are caught and reported as an error.
///
/// @returns every adapter of Vulkan, DX12 and Metal (one instance per backend, see `enumerate_with_report`); an
///          error only when every compiled backend panicked.
pub fn enumerate_adapters() -> Result<Vec<wgpu::Adapter>, String> {
    let (adapters, report) = enumerate_with_report();
    let tried: Vec<&BackendListing> = report.iter().filter(|b| b.compiled).collect();
    if adapters.is_empty() && !tried.is_empty() && tried.iter().all(|b| b.panicked) {
        return Err("WGPU adapter enumeration panicked".to_string());
    }
    Ok(adapters)
}

/// One line per backend saying what it listed, for error messages and the PC diagnostic test.
///
/// Example: `Vulkan: AMD Radeon RX 7900 XT (DiscreteGpu, driver AMD proprietary 2.0.x); DX12: none; Metal: not in
/// this build`. Adapter names and driver strings come from the local driver; they are trimmed to 96 characters and
/// control characters are dropped so a hostile driver string cannot forge log lines (CWE-117).
pub fn adapter_summary(report: &[BackendListing]) -> String {
    fn clean(s: &str) -> String {
        // SECURITY (CWE-117): no control characters (CR/LF) from driver strings in messages or logs.
        s.chars().filter(|c| !c.is_control()).take(96).collect()
    }
    report
        .iter()
        .map(|b| {
            let body = if !b.compiled {
                "not in this build".to_string()
            } else if b.panicked {
                "driver panicked while listing".to_string()
            } else if b.adapters.is_empty() {
                "no adapter (backend did not start or exposed none)".to_string()
            } else {
                b.adapters
                    .iter()
                    .map(|i| {
                        format!(
                            "{} ({:?}{}, driver {} {})",
                            clean(&i.name),
                            i.device_type,
                            if is_hardware(i) {
                                ""
                            } else {
                                ", not used: no hardware GPU"
                            },
                            clean(&i.driver),
                            clean(&i.driver_info)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!("{}: {}", b.backend, body)
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The adapter summary of a fresh listing (see `adapter_summary`). Lists adapters only; creates no device.
pub fn adapter_report() -> String {
    adapter_summary(&enumerate_with_report().1)
}

/// Chooses one of the hardware adapters from a `NEXUS_GPU_ADAPTER` value (shared by every GPU path).
///
/// Rules: empty or unset -> the first adapter; a number below the adapter count -> that index; anything else,
/// including a number that is too big for an index (for example `7900` for an RX 7900 XT) -> the first adapter whose
/// name contains the value, case-insensitive. Before 2026-12-20 an all-digit value was always an index, so
/// `NEXUS_GPU_ADAPTER=7900` picked nothing on the owner's PC (FM-PC-GPU-1).
///
/// @param names hardware adapter names in listing order; @param sel the variable's value, if set.
/// @returns the index into `names`, or `None` when nothing matches (callers refuse; they never fall back to another
///          adapter, so the owner's choice to keep the display GPU out is respected).
pub fn pick_adapter_index(names: &[String], sel: Option<&str>) -> Option<usize> {
    let sel = sel.map(str::trim).unwrap_or("");
    if sel.is_empty() {
        return if names.is_empty() { None } else { Some(0) };
    }
    if let Ok(i) = sel.parse::<usize>() {
        if i < names.len() {
            return Some(i);
        }
    }
    let want = sel.to_lowercase();
    names.iter().position(|n| n.to_lowercase().contains(&want))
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
    fn the_summary_strips_control_characters_and_names_every_backend() {
        let report = vec![
            BackendListing {
                backend: "Vulkan",
                compiled: true,
                panicked: false,
                adapters: Vec::new(),
            },
            BackendListing {
                backend: "DX12",
                compiled: true,
                panicked: true,
                adapters: Vec::new(),
            },
            BackendListing {
                backend: "Metal",
                compiled: false,
                panicked: false,
                adapters: Vec::new(),
            },
        ];
        let s = adapter_summary(&report);
        assert!(s.contains("Vulkan: no adapter"));
        assert!(s.contains("DX12: driver panicked"));
        assert!(s.contains("Metal: not in this build"));
        let mut info = wgpu::AdapterInfo {
            name: "Evil\r\nGPU".into(),
            vendor: 0,
            device: 0,
            device_type: wgpu::DeviceType::Cpu,
            device_pci_bus_id: String::new(),
            driver: "d".into(),
            driver_info: "i".into(),
            backend: wgpu::Backend::Vulkan,
            subgroup_min_size: 4,
            subgroup_max_size: 4,
            transient_saves_memory: None,
            limit_bucket: None,
        };
        info.name.push('\n');
        let s = adapter_summary(&[BackendListing {
            backend: "Vulkan",
            compiled: true,
            panicked: false,
            adapters: vec![info],
        }]);
        assert!(!s.contains('\n') && !s.contains('\r'));
        assert!(s.contains("EvilGPU (Cpu, not used: no hardware GPU"));
    }

    /// FM-PC-GPU-0 (PC diagnostic, listing only): prints every adapter each primary backend exposes, with its type
    /// and driver, and fails when no hardware adapter is listed. Creates no device, so it is safe on the display GPU.
    /// Run: `cargo test -p nexus-ternary-kernels --lib gpu_safety::tests::gpu_list_adapters -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn gpu_list_adapters() {
        /// Prints wgpu-core / wgpu-hal records (debug and up) so the run shows why a backend gave no adapter.
        struct WgpuLog;
        impl log::Log for WgpuLog {
            fn enabled(&self, m: &log::Metadata) -> bool {
                m.level() <= log::Level::Debug && m.target().starts_with("wgpu")
            }
            fn log(&self, r: &log::Record) {
                if self.enabled(r.metadata()) {
                    // SECURITY (CWE-117): one line per record, control characters dropped.
                    let msg: String = r
                        .args()
                        .to_string()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(400)
                        .collect();
                    println!("wgpu-log {} {}: {}", r.level(), r.target(), msg);
                }
            }
            fn flush(&self) {}
        }
        static LOGGER: WgpuLog = WgpuLog;
        if log::set_logger(&LOGGER).is_ok() {
            log::set_max_level(log::LevelFilter::Debug);
        }
        let (adapters, report) = enumerate_with_report();
        for b in &report {
            println!(
                "backend {}: compiled={} panicked={} adapters={}",
                b.backend,
                b.compiled,
                b.panicked,
                b.adapters.len()
            );
            for i in &b.adapters {
                println!(
                    "  {:?} | {} | type={:?} hardware={} | vendor=0x{:04x} device=0x{:04x} | driver={} {}",
                    i.backend, i.name, i.device_type, is_hardware(i), i.vendor, i.device, i.driver, i.driver_info
                );
            }
        }
        println!("summary: {}", adapter_summary(&report));
        assert!(
            adapters.iter().any(|a| is_hardware(&a.get_info())),
            "no hardware adapter: {}",
            adapter_summary(&report)
        );
    }

    #[test]
    fn adapter_pick_uses_small_numbers_as_index_and_big_numbers_as_name() {
        let names = vec![
            "AMD Radeon RX 7900 XT".to_string(),
            "Radeon RX 580 Series".to_string(),
        ];
        assert_eq!(pick_adapter_index(&names, None), Some(0));
        assert_eq!(pick_adapter_index(&names, Some("  ")), Some(0));
        assert_eq!(pick_adapter_index(&names, Some("1")), Some(1));
        assert_eq!(pick_adapter_index(&names, Some("7900")), Some(0));
        assert_eq!(pick_adapter_index(&names, Some("580")), Some(1));
        assert_eq!(pick_adapter_index(&names, Some("rx 580")), Some(1));
        assert_eq!(pick_adapter_index(&names, Some("2")), None);
        assert_eq!(pick_adapter_index(&names, Some("nvidia")), None);
        assert_eq!(pick_adapter_index(&[], None), None);
    }

    #[test]
    fn the_wait_deadline_is_below_the_windows_display_timeout() {
        assert!(SUBMISSION_TIMEOUT < Duration::from_secs(2));
    }
}
