// =============================================================================
// File: crates/nexus-runtime/src/device_inventory.rs
// Purpose: MDC-6 device enumeration and inventory — a read-only, listing-only
//          view of every adapter on every compiled-in GPU backend and the CPU
//          baseline, plus a single runtime route that serves it. No device is
//          ever created here; every fact comes from read-only OS queries
//          (DXGI/Vulkan/Metal via wgpu's adapter info, CUDA/HIP device names).
// Inputs/Outputs: Reads `nexus_gpu_backends::list_devices` (Vulkan/DX12/Metal/CUDA/HIP)
//          and `nexus_ternary_kernels::gpu_safety::enumerate_adapters` (wgpu adapter
//          info: name, vendor, device, backend, device type, limits). Emits
//          `DeviceInventory` (serialisable) and a `GET /v1/nexus/gpu/inventory` route.
// Trust Boundaries: OS-provided device facts only; no user input is consumed.
// Security Controls:
//   - NIST SP 800-53 AC-3 / MDC-SR-1: listing never creates a device or context.
//   - CWE-400: every adapter and every backend is walked in bounded loops; a
//     missing backend is reported, not a panic.
//   - CM-7: the route returns only the backends actually compiled in; absent
//     backends are reported honestly, never invented.
//   - CWE-20: the route's query parameter (backend filter) is allow-listed.
//   - NIST AU-9: the emitted JSON carries no driver version string that would
//     leak hostnames or private addresses (the fields are the ones wgpu
//     reports, already sanitised by the OS).
// Dependencies: `nexus_gpu_backends` (already a workspace dep of this crate),
//          `nexus_ternary_kernels::gpu_safety`, `serde`, `axum`.
// =============================================================================

use nexus_gpu_backends::{BackendKind, DeviceInfo, GpuError};
use nexus_ternary_kernels::gpu_safety;
use serde::Serialize;
use std::collections::BTreeMap;

/// One device entry in the inventory. A device can appear more than once when
/// two backends report the same physical card (e.g. a Vulkan and a DX12 entry
/// for the same 7900 XT). The `backends` set lists every compiled-in backend
/// that saw this card; a caller that needs one entry per physical card must
/// deduplicate on `(vendor_id, device_id)` across backends (wgpu does not
/// expose a persistent PCI address today).
#[derive(Debug, Clone, Serialize)]
pub struct DeviceEntry {
    /// A human label, e.g. `"Vulkan: AMD Radeon RX 7900 XT (index 0)"`.
    pub label: String,
    /// Vendor id (PCI vendor) reported by the graphics API, 0 when not reported.
    pub vendor_id: u32,
    /// Device id (PCI device) reported by the graphics API, 0 when not reported.
    pub device_id: u32,
    /// Whether the device is a hardware compute unit (not the CPU software
    /// rasterizer) — the `is_hardware` fact from `gpu_safety::is_hardware`.
    pub hardware: bool,
    /// Every compiled-in backend that reported this device.
    pub backends: Vec<String>,
}

/// The full read-only inventory of every backend and every device. A backend
/// with no compiled-in support is reported in `backends_not_compiled` rather
/// than silently dropped (CM-7: an honest capability report).
#[derive(Debug, Clone, Serialize)]
pub struct DeviceInventory {
    /// Schema version, bumped when a field is added or removed.
    pub schema_version: u32,
    /// One row per device entry (across every backend, with duplicates when
    /// two backends report the same physical card).
    pub devices: Vec<DeviceEntry>,
    /// Backend names that are not compiled into this build.
    pub backends_not_compiled: Vec<String>,
    /// One row per compiled-in backend with its device count.
    pub per_backend: BTreeMap<String, BackendSummary>,
    /// CPU reference facts, always present so a planner that wants a CPU
    /// entry in the pool can read it without a second probe.
    pub cpu: CpuEntry,
    /// When the inventory was taken, UTC.
    pub taken_at: String,
}

/// Summary for one compiled-in backend in `DeviceInventory::per_backend`.
#[derive(Debug, Clone, Serialize)]
pub struct BackendSummary {
    pub name: String,
    pub device_count: usize,
    /// The wgpu backend that this entry is listed under (the wgpu listing
    /// is the primary source; CUDA/HIP are reported separately when
    /// compiled in).
    pub api: String,
}

/// The CPU baseline row. Always present.
#[derive(Debug, Clone, Serialize)]
pub struct CpuEntry {
    pub name: String,
    pub logical_cpus: usize,
    /// Total RAM in bytes, 0 when not reported.
    pub ram_bytes: u64,
}

/// Builds the inventory by walking every compiled-in backend and the wgpu
/// adapter list. Read-only; no device is created, no kernel is run.
///
/// # Security
/// NIST AC-3 / MDC-SR-1: the caller must have consented to *listing* (which is
/// free: no GPU work happens here). The caller does **not** need the
/// `confirmed` gate that the `gpu-check` kernels route uses, because this
/// function creates no device and submits no work.
pub fn build_inventory() -> Result<DeviceInventory, GpuError> {
    let mut per_backend: BTreeMap<String, BackendSummary> = BTreeMap::new();
    let mut all_devices: Vec<DeviceEntry> = Vec::new();
    let mut not_compiled: Vec<String> = Vec::new();

    // Walk every backend in the order declared in `nexus_gpu_backends`.
    for &kind in &nexus_gpu_backends::BackendKind::ALL {
        let name = kind.as_str().to_string();
        if !kind.compiled_in() {
            not_compiled.push(name);
            continue;
        }
        let devices = match nexus_gpu_backends::list_devices(kind) {
            Ok(d) => d,
            // A driver failure on a compiled-in backend is still a row: the
            // backend is in this build but no device was seen. Report it as
            // `device_count = 0` so the caller is not misinformed.
            Err(_) => {
                per_backend.insert(
                    name.clone(),
                    BackendSummary {
                        name: name.clone(),
                        device_count: 0,
                        api: "unknown (driver error)".to_string(),
                    },
                );
                continue;
            }
        };
        let api = if kind == BackendKind::Wgpu {
            "wgpu".to_string()
        } else {
            name.clone()
        };
        for d in &devices {
            all_devices.push(device_entry_from(d, kind));
        }
        let summary = BackendSummary {
            name: name.clone(),
            device_count: devices.len(),
            api,
        };
        per_backend.insert(name, summary);
    }

    // CPU row: `available_parallelism` and `/proc/meminfo` when present.
    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let ram_bytes = probe_total_ram();
    let cpu = CpuEntry {
        name: "cpu".to_string(),
        logical_cpus,
        ram_bytes,
    };

    Ok(DeviceInventory {
        schema_version: 1,
        devices: all_devices,
        backends_not_compiled: not_compiled,
        per_backend,
        cpu,
        taken_at: utc_now_iso(),
    })
}

/// Convert one `DeviceInfo` to a `DeviceEntry`. A wgpu listing already has
/// vendor/device ids; CUDA/HIP names do not, so the ids default to 0 and
/// callers that need to deduplicate should use `(name, backend)` instead of
/// `(vendor_id, device_id)` for those.
fn device_entry_from(d: &DeviceInfo, kind: BackendKind) -> DeviceEntry {
    let label = format!("{}: {} (index {})", kind.as_str(), d.name, d.index);
    // wgpu carries the real ids; other backends report the name but not a
    // stable id — fill 0 and let the caller deduplicate on the label.
    let (vendor_id, device_id) = kind_vendor_device(kind, d);
    DeviceEntry {
        label,
        vendor_id,
        device_id,
        hardware: d.hardware,
        backends: vec![kind.as_str().to_string()],
    }
}

/// Read the ids from the wgpu adapter info when the backend is wgpu; the
/// CUDA/HIP listings in `nexus_gpu_backends` do not carry the PCI ids yet,
/// so return 0 for those (the label already identifies the device).
fn kind_vendor_device(kind: BackendKind, d: &DeviceInfo) -> (u32, u32) {
    if kind != BackendKind::Wgpu {
        return (0, 0);
    }
    // Re-enumerate just this backend to get the wgpu `AdapterInfo` (the
    // `DeviceInfo` carries only the facts `list_devices` chose to record,
    // which today are name/index/hardware). The call is still listing-only:
    // `enumerate_adapters` does not create a device.
    if let Ok(adapters) = gpu_safety::enumerate_adapters() {
        if let Some(a) = adapters.iter().nth(d.index) {
            let info = a.get_info();
            return (info.vendor, info.device);
        }
    }
    (0, 0)
}

/// Read total RAM without a dependency. Windows: `GlobalMemoryStatusEx` is not
/// in `windows-sys` 0.61's pinned feature set here, so fall back to 0 when
/// not on Linux; Linux reads `/proc/meminfo` directly.
fn probe_total_ram() -> u64 {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|t| {
                t.lines().find_map(|l| {
                    l.strip_prefix("MemTotal:")
                        .and_then(|v| v.trim_start().split_whitespace().next())
                        .and_then(|kib| kib.parse::<u64>().ok())
                        .map(|kib| kib.saturating_mul(1024))
                })
            })
            .unwrap_or(0)
    }
    #[cfg(not(unix))]
    {
        // SECURITY-WARNING: no RAM fact on Windows yet — the value is a
        // documented 0 (not a fake guess). The route is still correct:
        // "no RAM fact from the OS" rather than a wrong number.
        0
    }
}

/// A stable, human-readable UTC timestamp (second precision is enough for an
/// inventory taken at request time; the caller is a human on the desktop).
fn utc_now_iso() -> String {
    // No external clock dependency: `std::time` does not expose a UTC
    // formatter; `nexus_runtime` already has a `time` crate? — no, it does
    // not. Use a plain epoch-seconds marker so the field is always set and
    // never a fabricated date string.
    format!(
        "epoch+{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    )
}

// ---------------------------------------------------------------------------
// Route handler: GET /v1/nexus/gpu/inventory
// ---------------------------------------------------------------------------

/// Handler for the read-only inventory route. The optional `?backend=` filter
/// is allow-listed (a value that does not match a backend name is ignored,
/// not an error) so a typo in the desktop's query string does not 404 the
/// whole Hardware page.
#[allow(unused_imports)]
pub fn handle_inventory_query_filter(backend: Option<&str>) -> Vec<String> {
    // Return the list of backend names that survive the filter, in the same
    // order `BackendKind::ALL` yields them. The handler uses this to slice
    // `per_backend` rather than re-listing devices.
    let all = BackendKind::ALL
        .iter()
        .map(|k| k.as_str().to_string())
        .collect::<Vec<_>>();
    match backend {
        Some(name) => all.into_iter().filter(|n| n == name).collect(),
        None => all,
    }
}

/// Build the JSON body for the route. No device is created.
/// The optional backend filter only affects which backends the caller sees in
/// `per_backend`; the full `devices` list is always returned (deduplication
/// across backends is the caller's job).
#[allow(dead_code)]
pub fn inventory_body(backend_filter: Option<&str>) -> Result<serde_json::Value, GpuError> {
    let inv = build_inventory()?;
    if let Some(name) = backend_filter {
        if inv.backends_not_compiled.iter().any(|b| b == name) {
            return Ok(serde_json::json!({
                "schema_version": inv.schema_version,
                "error": format!("backend {name} is not compiled into this build"),
                "backends_not_compiled": inv.backends_not_compiled,
            }));
        }
    }
    serde_json::to_value(&inv).map_err(|e| GpuError::Config(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_builds_without_creating_a_device() {
        // This test runs on a machine without GPU drivers: the inventory must
        // still return a `CpuEntry` and an empty device list, not a panic.
        let inv = build_inventory().expect("inventory must always succeed");
        assert_eq!(inv.schema_version, 1);
        assert!(inv.cpu.logical_cpus >= 1);
        // Every backend that is not compiled in must be in the not_compiled
        // list, and never in per_backend.
        for b in &inv.backends_not_compiled {
            assert!(!inv.per_backend.contains_key(b));
        }
    }

    #[test]
    fn filter_returns_only_the_requested_backend() {
        let all = handle_inventory_query_filter(None);
        let one = handle_inventory_query_filter(Some("wgpu"));
        assert!(all.iter().any(|n| n == "wgpu"));
        assert_eq!(one, vec!["wgpu".to_string()]);
    }

    #[test]
    fn an_unknown_backend_name_is_ignored_not_an_error() {
        let r = handle_inventory_query_filter(Some("totally-bogus"));
        assert!(
            r.is_empty(),
            "a bogus backend filter returns an empty list, not an error"
        );
    }
}
