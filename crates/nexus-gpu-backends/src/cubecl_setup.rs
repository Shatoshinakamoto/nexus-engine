// =============================================================================
// File: crates/nexus-gpu-backends/src/cubecl_setup.rs
// Purpose: Build the wgpu 30 instance, adapter and device that CubeCL's wgpu runtime uses, under the same rules as
//          `nexus_ternary_kernels::gpu_safety` (which opens plain wgpu devices; CubeCL needs its own setup object).
// Inputs: an adapter index chosen by the person. Outputs: a registered `WgpuDevice` for CubeCL, or an error.
// Security (docs/security/gpu-safety-rules.md):
//   - GS-2: Vulkan | DX12 | Metal only. OpenGL (whose hidden contexts froze the display on 2026-12-01) and browser
//     WebGPU are never requested; `WGPU_BACKEND` and other environment overrides are not read.
//   - GS-6: hardware adapters only unless a test passes `allow_software`; no optional features beyond what the
//     adapter reports for limits; no debug or validation instance flags.
//   - GS-1: `list()` enumerates adapters only; no device is created.
// Dependencies: cubecl-wgpu 0.11.4 (re-exports wgpu 30.0.2).
// =============================================================================
// Standards: CWE-400 (bounded, cancellable GPU work so the display cannot hang) and NIST SP 800-53 SC-6 (resource availability), per the GS rules below.

use crate::{BackendKind, DeviceInfo, GpuError};
use cubecl::wgpu::wgpu;

/// SECURITY (GS-2): the only backends NEXUS ever asks wgpu 30 for.
fn backends() -> wgpu::Backends {
    wgpu::Backends::VULKAN | wgpu::Backends::DX12 | wgpu::Backends::METAL
}

fn instance() -> wgpu::Instance {
    let mut desc = wgpu::InstanceDescriptor::new_without_display_handle();
    desc.backends = backends();
    // SECURITY (GS-6): no DEBUG / VALIDATION flags in shipped code.
    desc.flags = wgpu::InstanceFlags::empty();
    wgpu::Instance::new(desc)
}

fn adapters(inst: &wgpu::Instance) -> Vec<wgpu::Adapter> {
    pollster::block_on(inst.enumerate_adapters(backends()))
}

/// Same test as `gpu_safety::is_hardware`: discrete, integrated or virtual GPUs, not CPU rasterisers.
fn is_hardware(info: &wgpu::AdapterInfo) -> bool {
    matches!(
        info.device_type,
        wgpu::DeviceType::DiscreteGpu
            | wgpu::DeviceType::IntegratedGpu
            | wgpu::DeviceType::VirtualGpu
    )
}

/// List adapters (no device creation).
pub fn list() -> Result<Vec<DeviceInfo>, GpuError> {
    let inst = instance();
    Ok(adapters(&inst)
        .iter()
        .enumerate()
        .map(|(index, a)| {
            let info = a.get_info();
            DeviceInfo {
                backend: BackendKind::CubeclWgpu,
                index,
                name: info.name.clone(),
                api: format!("{:?}", info.backend),
                device_type: format!("{:?}", info.device_type),
                hardware: is_hardware(&info),
            }
        })
        .collect())
}

/// Open adapter `index` and register it with CubeCL. Must run on the GPU worker thread (it creates a device).
pub fn open(index: usize, allow_software: bool) -> Result<cubecl::wgpu::WgpuDevice, GpuError> {
    let inst = instance();
    let adapter = adapters(&inst)
        .into_iter()
        .nth(index)
        .ok_or_else(|| GpuError::NoDevice(format!("wgpu has no adapter {index}")))?;
    let info = adapter.get_info();
    if !is_hardware(&info) && !allow_software {
        // SECURITY (GS-6): product code never runs on a software rasteriser.
        return Err(GpuError::NoDevice(format!(
            "adapter {index} is not a hardware GPU"
        )));
    }
    // SECURITY (GS-6): the adapter's own limits (CubeCL sizes buffers and workgroups against them), no optional
    // features, default memory hints. Every launch is still capped by MAX_SUBMISSION_MACS in cubecl_backend.
    let desc = wgpu::DeviceDescriptor {
        label: Some("nexus-cubecl-device"),
        required_features: wgpu::Features::empty(),
        required_limits: adapter.limits(),
        ..Default::default()
    };
    let (device, queue) = pollster::block_on(adapter.request_device(&desc))
        .map_err(|e| GpuError::Backend(format!("request_device failed: {e}")))?;
    let setup = cubecl::wgpu::WgpuSetup {
        backend: info.backend,
        instance: inst,
        adapter,
        device,
        queue,
    };
    // tasks_max = 1: every kernel launch is flushed as its own GPU submission, so no submission silently grows
    // beyond one bounded launch (GS-3).
    let options = cubecl::wgpu::RuntimeOptions::with_tasks_max(Some(1))
        .map_err(|e| GpuError::Config(format!("{e:?}")))?;
    cubecl::wgpu::try_init_device(setup, options).map_err(|e| GpuError::Backend(format!("{e:?}")))
}
