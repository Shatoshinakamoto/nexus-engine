//! Experimental Q8 model-tensor parity check, not autoregressive inference.
//! Security: CWE-125 and CWE-400: bound tensor slices, adapters, and requested work.

use crate::gpu_diagnostic::max_abs_error;
use nexus_ollama::{NexusFile, NexusTensorDtype};
use nexus_ternary_kernels::{gpu_q8::matvec_q8_0_wgpu_on_adapter, matvec_q8_0};
use serde::Serialize;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Serialize)]
pub struct Q8ShardResult {
    pub adapter_index: usize,
    pub adapter_name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub backend: String,
    pub device_type: String,
    pub start_row: usize,
    pub row_count: usize,
    pub max_abs_error: f32,
    /// Includes device creation, compilation, uploads, GPU execution and readback.
    pub wall_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct Q8ModelCheck {
    pub status: &'static str,
    pub model_path: String,
    pub tensor: String,
    pub tensor_shape: Vec<usize>,
    pub tested_rows: usize,
    pub shards: Vec<Q8ShardResult>,
    pub note: &'static str,
}

fn validate_request(adapter_indices: &[usize], requested_rows: usize) -> Result<(), String> {
    if adapter_indices.is_empty()
        || adapter_indices.len() > 8
        || requested_rows == 0
        || requested_rows > 1024
        || requested_rows < adapter_indices.len()
    {
        return Err(
            "Choose 1-8 adapters and 1-1024 rows, with at least one row per adapter".to_string(),
        );
    }
    let mut unique = adapter_indices.to_vec();
    unique.sort_unstable();
    unique.dedup();
    if unique.len() != adapter_indices.len() {
        return Err("Each adapter index must be unique".to_string());
    }
    Ok(())
}

/// Run selected Q8_0 tensor rows across explicitly selected hardware-class WGPU
/// adapters. Workers dispatch concurrently, then each result is compared with
/// the existing CPU Q8 kernel. No CPU fallback is used for GPU calculations.
/// Indices are per-enumeration and may refer to the same physical GPU.
pub fn check_q8_model_tensor(
    model: &Path,
    tensor_name: &str,
    adapter_indices: &[usize],
    requested_rows: usize,
) -> Result<Q8ModelCheck, String> {
    validate_request(adapter_indices, requested_rows)?;
    let file = NexusFile::open(model).map_err(|e| format!("Cannot open model: {e}"))?;
    let entry = file
        .tensor_entry(tensor_name)
        .ok_or_else(|| format!("Tensor '{tensor_name}' not found"))?;
    if entry.dtype != NexusTensorDtype::Q8_0
        || entry.shape.len() != 2
        || entry.shape[0] < requested_rows
    {
        return Err(
            "Tensor must be a 2D Q8_0 tensor with at least the requested row count".to_string(),
        );
    }
    let cols = entry.shape[1];
    if cols == 0 || cols > 65_536 || cols & 31 != 0 {
        return Err("Tensor columns must be a nonzero multiple of 32, at most 65536".to_string());
    }
    let row_bytes = (cols / 32).checked_mul(34).ok_or("Row size overflow")?;
    let bytes = requested_rows
        .checked_mul(row_bytes)
        .ok_or("Tensor size overflow")?;
    // Keep the opt-in diagnostic bounded; it does not load or benchmark the model.
    if bytes > 128 * 1024 * 1024 {
        return Err("Requested tensor slice exceeds the 128 MiB diagnostic limit".to_string());
    }
    let payload = file
        .tensor_bytes(entry)
        .map_err(|e| format!("Cannot read tensor: {e}"))?;
    let data = payload.get(..bytes).ok_or("Tensor payload is truncated")?;
    let input: Vec<f32> = (0..cols).map(|i| ((i % 17) as f32 - 8.0) / 8.0).collect();
    let mut cpu = vec![0.0_f32; requested_rows];
    matvec_q8_0(requested_rows, cols, data, &input, &mut cpu)
        .map_err(|e| format!("CPU reference failed: {e}"))?;
    let adapters = std::panic::catch_unwind(|| {
        wgpu::Instance::default().enumerate_adapters(wgpu::Backends::all())
    })
    .map_err(|_| "WGPU adapter enumeration panicked".to_string())?;
    let mut identities = std::collections::HashSet::new();
    for &index in adapter_indices {
        let adapter = adapters
            .get(index)
            .ok_or_else(|| format!("Adapter {index} is not available in this enumeration"))?;
        let info = adapter.get_info();
        if !matches!(
            info.device_type,
            wgpu::DeviceType::DiscreteGpu
                | wgpu::DeviceType::IntegratedGpu
                | wgpu::DeviceType::VirtualGpu
        ) {
            return Err(format!(
                "Adapter {index} is not a hardware-class WGPU adapter"
            ));
        }
        // WGPU lacks a reliable physical-device identifier. Refuse ambiguous
        // identical identities instead of claiming distinct-device execution.
        if !identities.insert((info.vendor, info.device, info.name)) {
            return Err("Selected adapters have indistinguishable identities; they could be one physical GPU exposed through multiple APIs".to_string());
        }
    }
    let shards = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (position, &index) in adapter_indices.iter().enumerate() {
            let start = requested_rows * position / adapter_indices.len();
            let end = requested_rows * (position + 1) / adapter_indices.len();
            let adapter = &adapters[index];
            let row_data = &data[start * row_bytes..end * row_bytes];
            let reference = &cpu[start..end];
            let x = &input;
            handles.push(scope.spawn(move || -> Result<Q8ShardResult, String> {
                let info = adapter.get_info();
                let time = Instant::now();
                let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    matvec_q8_0_wgpu_on_adapter(adapter, end - start, cols, row_data, x)
                }))
                .map_err(|_| format!("Adapter {index} GPU kernel or driver panicked"))??;
                let max_abs_error = max_abs_error(reference, &output)
                    .map_err(|e| format!("Adapter {index}: {e}"))?;
                Ok(Q8ShardResult {
                    adapter_index: index,
                    adapter_name: info.name,
                    vendor_id: info.vendor,
                    device_id: info.device,
                    backend: format!("{:?}", info.backend),
                    device_type: format!("{:?}", info.device_type),
                    start_row: start,
                    row_count: end - start,
                    max_abs_error,
                    wall_ms: time.elapsed().as_secs_f64() * 1000.0,
                })
            }));
        }
        let mut completed = Vec::new();
        let mut first_error = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(result)) => completed.push(result),
                Ok(Err(err)) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some("GPU worker panicked".to_string());
                    }
                }
            }
        }
        if let Some(err) = first_error {
            Err(err)
        } else {
            Ok(completed)
        }
    })?;
    Ok(Q8ModelCheck {
        status: "passed", model_path: model.display().to_string(), tensor: tensor_name.to_string(),
        tensor_shape: entry.shape.clone(), tested_rows: requested_rows, shards,
        note: "One fixed input and Q8 tensor slice only, not model inference or a throughput benchmark. Adapter indices are transient and may duplicate physical devices; parallel dispatch does not prove hardware overlap. No CPU fallback.",
    })
}

#[cfg(test)]
mod tests {
    use super::validate_request;

    #[test]
    fn validates_adapter_count_indices_and_rows() {
        assert!(validate_request(&[0, 1], 64).is_ok());
        assert!(validate_request(&[], 1).is_err());
        assert!(validate_request(&[0, 0], 64).is_err());
        assert!(validate_request(&[0, 1], 1).is_err());
        assert!(validate_request(&[0], 1025).is_err());
        assert!(validate_request(&(0..9).collect::<Vec<_>>(), 64).is_err());
    }
}
