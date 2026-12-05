// =============================================================================
// File: crates/nexus-gpu-backends/src/lib.rs
// Purpose: One selectable GPU backend layer for NEXUS (roadmap MDC-19 / MDC-4, owner request 2026-12-02: "keep and
//          support rust WGPU just give capability to choose others [...] include support for the others so later on
//          we don't have to implement them"). The existing wgpu 0.20 WGSL Q8_0 kernel stays the default backend;
//          CubeCL kernels add wgpu 30 (Vulkan / D3D12 / Metal), NVIDIA CUDA and AMD ROCm HIP, each an optional feature.
// Inputs: a backend choice (`BackendKind`, from a CLI flag or `NEXUS_GPU_BACKEND`), a device index, a validated Q8_0
//         matrix and f32 inputs. Outputs: f32 results computed on that GPU.
// Trust boundaries: model bytes are untrusted (validated before upload); the GPU driver is trusted but may hang, so
//         every wait is bounded and the caller gets an error instead of a frozen thread.
// Security controls (docs/security/gpu-safety-rules.md, GS-1..GS-9):
//   - GS-1/AC-3: nothing here runs at start-up; a device is created only when a caller asks for a backend.
//   - GS-2: wgpu devices come from `gpu_safety` (0.20) or `cubecl_setup` (30) with Vulkan|DX12|Metal only, never GL.
//   - GS-3/CWE-400: every launch is at most `MAX_SUBMISSION_MACS` multiply-adds; bigger matrices are split by rows.
//   - GS-4/CWE-835: every CubeCL submission is waited for with a deadline on a worker thread (`worker.rs`).
//   - GS-5/CWE-662: `gpu_safety::lock()` is held for the whole life of a NEXUS GPU job (one job at a time).
//   - GS-6: hardware adapters only, no optional features, no validation layers.
//   - GS-7/CWE-755: GPU errors and panics inside a backend become `Err`, never a CPU fallback or a retry loop.
//   - CWE-20/125/190: shapes and lengths validated with checked arithmetic before any upload.
// Dependencies: nexus-ternary-kernels (WGSL backend, CPU reference, safety helpers); cubecl 0.11.4 (optional).
// =============================================================================

//! Selectable GPU backends: `wgpu` (default, existing WGSL kernel), `cubecl-wgpu`, `cubecl-cuda`, `cubecl-hip`.

use serde::Serialize;
use std::fmt;

#[cfg(any(
    feature = "cubecl-wgpu",
    feature = "cubecl-cuda",
    feature = "cubecl-hip"
))]
mod cubecl_backend;
#[cfg(feature = "cubecl-wgpu")]
mod cubecl_setup;
#[cfg(any(
    feature = "cubecl-wgpu",
    feature = "cubecl-cuda",
    feature = "cubecl-hip"
))]
mod worker;

pub mod q8;

pub use q8::{cpu_attention_decode, cpu_q8_matvec, Q8Matrix};

/// SECURITY (GS-3): the largest number of multiply-adds one GPU launch may contain, the same cap as
/// `nexus_ternary_kernels::gpu_safety::MAX_SUBMISSION_MACS` so every backend obeys one rule.
pub const MAX_SUBMISSION_MACS: u64 = nexus_ternary_kernels::gpu_safety::MAX_SUBMISSION_MACS;

/// SECURITY (GS-4): deadline for one submission, the same as `gpu_safety::SUBMISSION_TIMEOUT` (1.5 s, below the
/// 2 s Windows TDR limit).
pub const SUBMISSION_TIMEOUT: std::time::Duration =
    nexus_ternary_kernels::gpu_safety::SUBMISSION_TIMEOUT;

/// Deadline for the first launch of a kernel. It includes shader compilation, which runs on the CPU; the GPU part of
/// that launch is a single tiny row, so the display GPU is never busy for long.
pub const PREPARE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Environment variable that picks the backend when a caller does not pass one.
pub const BACKEND_ENV: &str = "NEXUS_GPU_BACKEND";

/// A GPU backend NEXUS can run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    /// The existing wgpu 0.20 WGSL kernel in `nexus-ternary-kernels` (default, always compiled).
    Wgpu,
    /// CubeCL kernels over wgpu 30 on Vulkan, Direct3D 12 or Metal.
    CubeclWgpu,
    /// CubeCL kernels on NVIDIA CUDA.
    CubeclCuda,
    /// CubeCL kernels on AMD ROCm HIP.
    CubeclHip,
}

impl BackendKind {
    /// Every backend this crate knows, compiled in or not.
    pub const ALL: [BackendKind; 4] = [
        BackendKind::Wgpu,
        BackendKind::CubeclWgpu,
        BackendKind::CubeclCuda,
        BackendKind::CubeclHip,
    ];

    /// Stable name used on the command line, in `NEXUS_GPU_BACKEND` and in JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            BackendKind::Wgpu => "wgpu",
            BackendKind::CubeclWgpu => "cubecl-wgpu",
            BackendKind::CubeclCuda => "cubecl-cuda",
            BackendKind::CubeclHip => "cubecl-hip",
        }
    }

    /// Parse a backend name. SECURITY (CWE-20): allow-list of four exact names; anything else is refused.
    pub fn parse(name: &str) -> Result<Self, GpuError> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == name.trim())
            .ok_or_else(|| {
                GpuError::Config(format!(
                    "unknown GPU backend (allowed: {})",
                    Self::names().join(", ")
                ))
            })
    }

    /// The backend named by `NEXUS_GPU_BACKEND`, else `wgpu`. An invalid value is an error (fail closed), not a
    /// silent fallback to another GPU stack.
    pub fn from_env() -> Result<Self, GpuError> {
        match std::env::var(BACKEND_ENV) {
            Ok(v) if !v.trim().is_empty() => Self::parse(&v),
            _ => Ok(BackendKind::Wgpu),
        }
    }

    /// Whether this build contains the backend (the Cargo feature was on).
    pub fn compiled_in(self) -> bool {
        match self {
            BackendKind::Wgpu => true,
            BackendKind::CubeclWgpu => cfg!(feature = "cubecl-wgpu"),
            BackendKind::CubeclCuda => cfg!(feature = "cubecl-cuda"),
            BackendKind::CubeclHip => cfg!(feature = "cubecl-hip"),
        }
    }

    /// Whether the backend can run the decode-attention kernel (the WGSL backend has only the Q8_0 matvec today).
    pub fn has_attention(self) -> bool {
        !matches!(self, BackendKind::Wgpu)
    }

    fn names() -> Vec<&'static str> {
        Self::ALL.iter().map(|k| k.as_str()).collect()
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors from the backend layer. Messages never contain model bytes or paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuError {
    /// Bad shapes, sizes or choices.
    Config(String),
    /// The backend is not compiled into this build.
    NotCompiled(BackendKind),
    /// No device at that index, or the driver/runtime is missing.
    NoDevice(String),
    /// The GPU did not finish in time; NEXUS stopped waiting (GS-4).
    Timeout(String),
    /// Any other backend failure, including a panic inside the backend.
    Backend(String),
}

impl fmt::Display for GpuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GpuError::Config(m) => write!(f, "configuration: {m}"),
            GpuError::NotCompiled(k) => write!(
                f,
                "backend {k} is not compiled into this build (Cargo feature {k})"
            ),
            GpuError::NoDevice(m) => write!(f, "no device: {m}"),
            GpuError::Timeout(m) => write!(f, "timeout: {m}"),
            GpuError::Backend(m) => write!(f, "backend: {m}"),
        }
    }
}

impl std::error::Error for GpuError {}

/// One device a backend can see. Listing creates no device (GS-1); for CUDA and HIP only the count is known before
/// a device is opened, so the name says so.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfo {
    pub backend: BackendKind,
    pub index: usize,
    pub name: String,
    /// Graphics API under wgpu backends (`Vulkan`, `Dx12`, `Metal`), or the compute API.
    pub api: String,
    /// `DiscreteGpu`, `IntegratedGpu`, ... for wgpu; `Gpu` for CUDA/HIP.
    pub device_type: String,
    /// Whether the GPU safety rules allow running on it (hardware adapter).
    pub hardware: bool,
}

/// List the devices of one backend without creating a device.
pub fn list_devices(kind: BackendKind) -> Result<Vec<DeviceInfo>, GpuError> {
    if !kind.compiled_in() {
        return Err(GpuError::NotCompiled(kind));
    }
    match kind {
        BackendKind::Wgpu => {
            let adapters = nexus_ternary_kernels::gpu_safety::enumerate_adapters()
                .map_err(GpuError::NoDevice)?;
            Ok(adapters
                .iter()
                .enumerate()
                .map(|(index, a)| {
                    let info = a.get_info();
                    DeviceInfo {
                        backend: kind,
                        index,
                        name: info.name.clone(),
                        api: format!("{:?}", info.backend),
                        device_type: format!("{:?}", info.device_type),
                        hardware: nexus_ternary_kernels::gpu_safety::is_hardware(&info),
                    }
                })
                .collect())
        }
        #[cfg(feature = "cubecl-wgpu")]
        BackendKind::CubeclWgpu => cubecl_setup::list(),
        #[cfg(feature = "cubecl-cuda")]
        BackendKind::CubeclCuda => Ok(cubecl_backend::list_cuda()),
        #[cfg(feature = "cubecl-hip")]
        BackendKind::CubeclHip => Ok(cubecl_backend::list_hip()),
        #[allow(unreachable_patterns)]
        _ => Err(GpuError::NotCompiled(kind)),
    }
}

/// Options for opening a backend.
#[derive(Debug, Clone, Copy)]
pub struct OpenOptions {
    pub kind: BackendKind,
    pub device_index: usize,
    /// Allow a software (CPU-emulated) adapter. Only for tests on machines with no GPU; the GPU safety rules forbid
    /// it in product code because software adapters say nothing about real GPUs.
    pub allow_software: bool,
}

/// A Q8_0 matrix resident on one GPU, ready for repeated matvecs.
pub struct GpuQ8 {
    inner: GpuQ8Inner,
    rows: usize,
    cols: usize,
}

enum GpuQ8Inner {
    /// `None` after the device was lost: it is never used again (GS-7, no retry on the GPU).
    Wgsl(Option<Box<nexus_ternary_kernels::gpu_q8::PreparedQ8Matvec>>),
    #[cfg(any(
        feature = "cubecl-wgpu",
        feature = "cubecl-cuda",
        feature = "cubecl-hip"
    ))]
    Cubecl(cubecl_backend::CubeclQ8),
}

impl GpuQ8 {
    /// Upload `matrix` to the chosen device. This is GPU work: callers must have the person's consent (GS-1).
    pub fn open(opts: OpenOptions, matrix: &Q8Matrix) -> Result<Self, GpuError> {
        if !opts.kind.compiled_in() {
            return Err(GpuError::NotCompiled(opts.kind));
        }
        let inner = match opts.kind {
            BackendKind::Wgpu => {
                // The WGSL kernel refuses matrices above the cap instead of splitting them (its own GS-3 check).
                let adapters = nexus_ternary_kernels::gpu_safety::enumerate_adapters()
                    .map_err(GpuError::NoDevice)?;
                let adapter = adapters.get(opts.device_index).ok_or_else(|| {
                    GpuError::NoDevice(format!("wgpu has no adapter {}", opts.device_index))
                })?;
                // SECURITY (GS-7, CWE-755): wgpu 0.20 panics on an uncaptured device error (seen 2026-12-02 on an
                // RX 580: "Parent device is lost" while creating the pipeline). Catch it and report the device as
                // lost instead of crashing the caller.
                let prepared = guarded(|| {
                    nexus_ternary_kernels::gpu_q8::PreparedQ8Matvec::new(
                        adapter,
                        matrix.rows(),
                        matrix.cols(),
                        matrix.raw(),
                    )
                })?;
                GpuQ8Inner::Wgsl(Some(Box::new(prepared)))
            }
            #[cfg(any(
                feature = "cubecl-wgpu",
                feature = "cubecl-cuda",
                feature = "cubecl-hip"
            ))]
            _ => GpuQ8Inner::Cubecl(cubecl_backend::CubeclQ8::open(opts, matrix)?),
            #[cfg(not(any(
                feature = "cubecl-wgpu",
                feature = "cubecl-cuda",
                feature = "cubecl-hip"
            )))]
            _ => return Err(GpuError::NotCompiled(opts.kind)),
        };
        Ok(Self {
            inner,
            rows: matrix.rows(),
            cols: matrix.cols(),
        })
    }

    /// `out = W x` on the GPU. `x.len()` must equal the column count.
    pub fn matvec(&mut self, x: &[f32]) -> Result<Vec<f32>, GpuError> {
        if x.len() != self.cols {
            return Err(GpuError::Config(
                "input length does not match the matrix columns".into(),
            ));
        }
        let out = match &mut self.inner {
            GpuQ8Inner::Wgsl(slot) => {
                let p = slot.as_mut().ok_or_else(|| {
                    GpuError::Backend(
                        "this GPU device was lost earlier and is no longer used".into(),
                    )
                })?;
                match guarded(|| p.matvec(x)) {
                    Ok(v) => v,
                    Err(e) => {
                        // SECURITY (GS-7): drop the device after any panic or error; never reuse it.
                        *slot = None;
                        return Err(e);
                    }
                }
            }
            #[cfg(any(
                feature = "cubecl-wgpu",
                feature = "cubecl-cuda",
                feature = "cubecl-hip"
            ))]
            GpuQ8Inner::Cubecl(c) => c.matvec(x)?,
        };
        if out.len() != self.rows {
            return Err(GpuError::Backend(
                "GPU returned the wrong number of rows".into(),
            ));
        }
        Ok(out)
    }
}

/// Run a WGSL-backend call, turning both its `Err(String)` and a panic inside wgpu 0.20 into `GpuError`.
/// SECURITY (GS-7, CWE-755): wgpu 0.20's default uncaptured-error handler panics (for example on a lost device).
fn guarded<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, GpuError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r.map_err(GpuError::Backend),
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            // CWE-209: one line, truncated; no backtrace.
            let first: String = msg
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(200)
                .collect();
            Err(GpuError::Backend(format!(
                "the GPU device failed or was lost ({first}); NEXUS stopped using it"
            )))
        }
    }
}

/// Single-head decode attention on the GPU: `softmax(K q * scale) V` for one query (`d` values) against `n` cached
/// positions. Only CubeCL backends have this kernel today.
pub fn attention_decode(
    opts: OpenOptions,
    q: &[f32],
    k: &[f32],
    v: &[f32],
    n: usize,
    d: usize,
    iterations: usize,
) -> Result<(Vec<f32>, Vec<std::time::Duration>), GpuError> {
    q8::check_attention_shape(q, k, v, n, d)?;
    if !opts.kind.compiled_in() {
        return Err(GpuError::NotCompiled(opts.kind));
    }
    if !opts.kind.has_attention() {
        return Err(GpuError::Config(format!(
            "backend {} has no attention kernel yet",
            opts.kind
        )));
    }
    #[cfg(any(
        feature = "cubecl-wgpu",
        feature = "cubecl-cuda",
        feature = "cubecl-hip"
    ))]
    {
        cubecl_backend::attention_decode(opts, q, k, v, n, d, iterations)
    }
    #[cfg(not(any(
        feature = "cubecl-wgpu",
        feature = "cubecl-cuda",
        feature = "cubecl-hip"
    )))]
    {
        let _ = iterations;
        Err(GpuError::NotCompiled(opts.kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wgsl_panics_become_errors() {
        let e = guarded::<()>(|| {
            panic!("wgpu error: Validation Error\n\nCaused by:\n    Parent device is lost")
        })
        .unwrap_err();
        assert!(
            matches!(e, GpuError::Backend(ref m) if m.contains("Parent device is lost")),
            "{e}"
        );
        assert_eq!(
            guarded(|| Err::<(), _>("refused".to_string())).unwrap_err(),
            GpuError::Backend("refused".into())
        );
        assert_eq!(guarded(|| Ok::<_, String>(5)).unwrap(), 5);
    }

    #[test]
    fn backend_names_round_trip_and_unknown_is_refused() {
        for k in BackendKind::ALL {
            assert_eq!(BackendKind::parse(k.as_str()).unwrap(), k);
        }
        assert!(BackendKind::parse("opengl").is_err());
        assert!(BackendKind::parse("").is_err());
        assert!(BackendKind::parse("wgpu;rm").is_err());
    }

    #[test]
    fn wgpu_is_always_compiled_and_is_the_default() {
        assert!(BackendKind::Wgpu.compiled_in());
        assert!(!BackendKind::Wgpu.has_attention());
    }

    #[test]
    fn not_compiled_backend_is_an_error_not_a_fallback() {
        for k in BackendKind::ALL {
            if !k.compiled_in() {
                assert_eq!(list_devices(k).unwrap_err(), GpuError::NotCompiled(k));
            }
        }
    }
}
