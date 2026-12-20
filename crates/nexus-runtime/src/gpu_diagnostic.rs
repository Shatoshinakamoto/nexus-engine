//! Opt-in, strict per-adapter WGPU kernel diagnostics. This is not model inference.
//! Security: CWE-400: bounded fixture and adapter diagnostics; hardware failures are reported.
//! GPU safety (2026-12-01, owner report of a Windows display stall during the desktop GPU check): adapters are listed
//! through `nexus_ternary_kernels::gpu_safety` (Vulkan/DX12/Metal only, never OpenGL), and test kernels run only when
//! the caller opts in (`run_kernels`), because WGPU cannot tell which adapter drives the screen. Each kernel is a
//! bounded job with a bounded wait, one at a time (GS-1..GS-6, docs/features/gpu-safety.md).

use nexus_ternary_kernels::{
    f32_to_f16, gpu_q8::matvec_q8_0_wgpu_on_adapter, matvec_q8_0, QuantizedTernaryMatrix,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct AdapterDiagnostic {
    /// An enumeration index for this run only; not a persistent device ID.
    pub index: usize,
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub backend: String,
    pub device_type: String,
    pub status: String,
    /// Error for the global-scale ternary fixture.
    pub max_abs_error: Option<f32>,
    /// Error for the Q8_0 fixture, when it ran successfully.
    pub q8_max_abs_error: Option<f32>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct GpuDiagnostic {
    pub schema_version: u32,
    pub status: String,
    pub adapters: Vec<AdapterDiagnostic>,
    pub note: &'static str,
}

pub(crate) fn max_abs_error(reference: &[f32], actual: &[f32]) -> std::result::Result<f32, String> {
    if reference.len() != actual.len() {
        return Err("GPU result length mismatch".to_string());
    }
    let mut maximum = 0.0_f32;
    for (&expected, &observed) in reference.iter().zip(actual.iter()) {
        if !expected.is_finite() || !observed.is_finite() {
            return Err("Non-finite GPU or CPU result".to_string());
        }
        let delta = (expected - observed).abs();
        if delta > 1e-4 * (1.0 + expected.abs()) {
            return Err(format!(
                "GPU result mismatch: expected {expected}, got {observed}"
            ));
        }
        maximum = maximum.max(delta);
    }
    Ok(maximum)
}

/// Enumerates WGPU adapters and runs a small strict GPU-only ternary fixture on
/// each hardware adapter. Individual adapters may represent the same physical
/// device on different graphics APIs; WGPU does not expose enough identity or
/// VRAM information here to safely merge or deduplicate them.
///
/// @param run_kernels false: only list the adapters (no device is created, nothing runs on any GPU); true: also run
///        the two tiny parity kernels on each hardware adapter. Any adapter may be the one drawing the screen, so
///        callers pass true only after the person agreed (desktop: native confirmation; CLI: `gpu-test`).
pub fn run_gpu_diagnostic(run_kernels: bool) -> std::result::Result<GpuDiagnostic, String> {
    // SECURITY (GS-1): primary backends only; driver panics during enumeration are caught.
    let adapters = nexus_ternary_kernels::gpu_safety::enumerate_adapters()?;

    let rows = 17;
    let cols = 19; // Deliberately exercise packed rows that are not byte-aligned.
    let weights: Vec<f32> = (0..rows * cols)
        .map(|i| ((i * 7 % 13) as f32 - 6.0) / 6.0)
        .collect();
    let input: Vec<f32> = (0..cols).map(|i| (i as f32 - 9.0) / 7.0).collect();
    let matrix = QuantizedTernaryMatrix::quantize(rows, cols, &weights)
        .map_err(|e| format!("Cannot construct diagnostic matrix: {e}"))?;
    let reference = matrix.matmul_cpu(&input);
    // One Q8_0 block per row (34 bytes) exercises unaligned row starts.
    let q8_rows = 5;
    let q8_cols = 32;
    let mut q8_data = Vec::new();
    for row in 0..q8_rows {
        let scale = if row % 2 == 0 { 0.125 } else { -0.5 };
        q8_data.extend_from_slice(&f32_to_f16(scale).to_le_bytes());
        for col in 0..q8_cols {
            let value = ((row * 37 + col * 11) % 256) as u8;
            q8_data.push(value);
        }
    }
    let q8_input: Vec<f32> = (0..q8_cols).map(|i| (i as f32 - 15.0) / 8.0).collect();
    let mut q8_reference = vec![0.0_f32; q8_rows];
    matvec_q8_0(q8_rows, q8_cols, &q8_data, &q8_input, &mut q8_reference)
        .map_err(|e| format!("Cannot compute Q8_0 reference: {e}"))?;
    let mut results = Vec::new();
    for (index, adapter) in adapters.iter().enumerate() {
        let info = adapter.get_info();
        let is_hardware = nexus_ternary_kernels::gpu_safety::is_hardware(&info);
        let mut result = AdapterDiagnostic {
            index,
            name: info.name,
            vendor_id: info.vendor,
            device_id: info.device,
            backend: format!("{:?}", info.backend),
            device_type: format!("{:?}", info.device_type),
            status: if is_hardware {
                "listed_not_tested"
            } else {
                "skipped_software_or_unknown"
            }
            .to_string(),
            max_abs_error: None,
            q8_max_abs_error: None,
            error: None,
        };
        // SECURITY: no GPU work at all unless the person opted in (the adapter may be drawing the screen).
        if is_hardware && run_kernels {
            let calculation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                matrix.matmul_wgpu_on_adapter(&input, adapter)
            }));
            let checked = match calculation {
                Ok(Ok(values)) => max_abs_error(&reference, &values),
                Ok(Err(err)) => Err(err),
                Err(_) => Err("GPU kernel or driver panicked".to_string()),
            };
            match checked {
                Ok(error) => {
                    result.max_abs_error = Some(error);
                    let q8_calculation =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            matvec_q8_0_wgpu_on_adapter(
                                adapter, q8_rows, q8_cols, &q8_data, &q8_input,
                            )
                        }));
                    let q8_checked = match q8_calculation {
                        Ok(Ok(values)) => max_abs_error(&q8_reference, &values),
                        Ok(Err(err)) => Err(err),
                        Err(_) => Err("Q8_0 GPU kernel or driver panicked".to_string()),
                    };
                    match q8_checked {
                        Ok(q8_error) => {
                            result.status = "passed".to_string();
                            result.q8_max_abs_error = Some(q8_error);
                        }
                        Err(error) => {
                            result.status = "failed".to_string();
                            result.error = Some(format!("Q8_0: {error}"));
                        }
                    }
                }
                Err(error) => {
                    result.status = "failed".to_string();
                    result.error = Some(format!("Ternary: {error}"));
                }
            }
        }
        results.push(result);
    }
    let passed = results.iter().filter(|r| r.status == "passed").count();
    let failed = results.iter().any(|r| r.status == "failed");
    let listed = results.iter().any(|r| r.status == "listed_not_tested");
    let status = if failed {
        "failed"
    } else if !run_kernels && listed {
        "listed_not_tested"
    } else if passed == 0 {
        "no_hardware_compute_tested"
    } else {
        "passed"
    };
    Ok(GpuDiagnostic {
        schema_version: 2,
        status: status.to_string(),
        adapters: results,
        note: "Tiny global-scale ternary and Q8_0 matvec fixtures only; no model inference, multi-GPU execution or CPU fallback. Entries may be duplicate physical devices across APIs; VRAM is unknown.",
    })
}

#[cfg(test)]
mod tests {
    use super::max_abs_error;

    #[test]
    fn parity_comparison_rejects_invalid_results() {
        assert_eq!(max_abs_error(&[1.0, -2.0], &[1.0, -2.0]).unwrap(), 0.0);
        assert!(max_abs_error(&[1.0], &[1.01]).is_err());
        assert!(max_abs_error(&[1.0], &[f32::NAN]).is_err());
        assert!(max_abs_error(&[1.0], &[]).is_err());
    }
}
