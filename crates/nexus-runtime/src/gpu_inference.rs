//! Experimental opt-in single Q8 tensor offload for native inference.
//! Security: CWE-125/CWE-190/CWE-400: validate shape, sizes, device limits and budget.
//! The selected tensor is loaded only if execution actually reaches it. All other
//! operators run on the CPU. No GPU errors silently fall back to the CPU.

use crate::error::{Result, RuntimeError};
use nexus_ollama::{NexusFile, NexusTensorDtype};
use nexus_ternary_kernels::gpu_q8::PreparedQ8Matvec;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

/// Explicit configuration for one GPU-resident Q8_0 tensor.
#[derive(Debug, Clone)]
pub struct GpuQ8Options {
    /// Canonical tensor name. Only this matrix can execute on the GPU.
    pub tensor: String,
    /// Transient index from `gpu-test` adapter enumeration.
    pub adapter_index: usize,
    /// Maximum estimated bytes for this tensor's GPU buffers, not total VRAM.
    pub buffer_budget_bytes: u64,
}

/// The adapter identity observed in this invocation, not a physical device ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuQ8Device {
    pub adapter_index: usize,
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub backend: String,
    pub device_type: String,
    pub tensor: String,
}

/// Checked logical allocation size: padded weights, input, output, readback,
/// and the uniform. Driver allocation, staging and allocator overhead are extra.
fn buffer_bytes(rows: usize, cols: usize, data_len: u64) -> std::result::Result<u64, String> {
    if rows == 0 || cols == 0 || cols & 31 != 0 {
        return Err("Q8 tensor must have nonzero rows and columns divisible by 32".into());
    }
    let rows = u64::try_from(rows).map_err(|_| "row count overflow")?;
    let cols = u64::try_from(cols).map_err(|_| "column count overflow")?;
    let bytes = rows
        .checked_mul(cols / 32)
        .and_then(|n| n.checked_mul(34))
        .ok_or("Q8 tensor size overflow")?;
    if bytes != data_len
        || bytes > u64::from(u32::MAX)
        || rows > u64::from(u32::MAX)
        || cols > u64::from(u32::MAX)
    {
        return Err("Q8 tensor byte length or GPU indexing limit invalid".into());
    }
    let padded = bytes
        .checked_add(3)
        .map(|n| n & !3)
        .ok_or("Q8 padding overflow")?;
    let input = cols.checked_mul(4).ok_or("input size overflow")?;
    let outputs = rows.checked_mul(8).ok_or("output size overflow")?;
    padded
        .checked_add(input)
        .and_then(|n| n.checked_add(outputs))
        .and_then(|n| n.checked_add(16))
        .ok_or_else(|| "GPU buffer size overflow".into())
}

pub(crate) struct GpuQ8Offload {
    tensor: String,
    rows: usize,
    cols: usize,
    adapter: wgpu::Adapter,
    device: GpuQ8Device,
    prepared: Mutex<Option<PreparedQ8Matvec>>,
}

impl GpuQ8Offload {
    pub(crate) fn new(file: &NexusFile, options: GpuQ8Options) -> Result<Self> {
        let entry = file.tensor_entry(&options.tensor).ok_or_else(|| {
            RuntimeError::InvalidInput(format!("GPU tensor '{}' not found", options.tensor))
        })?;
        if entry.dtype != NexusTensorDtype::Q8_0 || entry.shape.len() != 2 {
            // A GGUF tensor that runs on its stored blocks has a switch that copies it to Q8_0 instead: name it.
            use nexus_ollama::native_weights::{KQUANT_SWITCH, LOWBIT_SWITCH};
            let way_out = match entry.dtype {
                NexusTensorDtype::LowBit(_) => format!(" ({LOWBIT_SWITCH}=0 copies it to Q8_0)"),
                NexusTensorDtype::Q4_K
                | NexusTensorDtype::Q5_K
                | NexusTensorDtype::Q6_K
                | NexusTensorDtype::BF16 => format!(" ({KQUANT_SWITCH}=0 copies it to Q8_0)"),
                _ => String::new(),
            };
            return Err(RuntimeError::InvalidInput(format!(
                "GPU offload requires a two-dimensional Q8_0 tensor, and '{}' is {}{way_out}",
                options.tensor,
                entry.dtype.as_str(),
            )));
        }
        let rows = entry.shape[0];
        let cols = entry.shape[1];
        let required =
            buffer_bytes(rows, cols, entry.byte_len).map_err(RuntimeError::InvalidInput)?;
        if required > options.buffer_budget_bytes {
            return Err(RuntimeError::InvalidInput(format!(
                "Q8 GPU buffers require at least {required} bytes; budget is {} bytes",
                options.buffer_budget_bytes
            )));
        }
        // SECURITY (GPU safety GS-1): the same primary-backend enumeration as the GPU check, so adapter indices
        // match and OpenGL is never opened.
        let mut adapters = nexus_ternary_kernels::gpu_safety::enumerate_adapters()
            .map_err(RuntimeError::InvalidInput)?;
        if options.adapter_index >= adapters.len() {
            return Err(RuntimeError::InvalidInput(
                "GPU adapter index is not present in this enumeration".into(),
            ));
        }
        let adapter = adapters.remove(options.adapter_index);
        let info = adapter.get_info();
        if !nexus_ternary_kernels::gpu_safety::is_hardware(&info) {
            return Err(RuntimeError::InvalidInput(
                "GPU offload requires a hardware-class WGPU adapter".into(),
            ));
        }
        let device = GpuQ8Device {
            adapter_index: options.adapter_index,
            name: info.name,
            vendor_id: info.vendor,
            device_id: info.device,
            backend: format!("{:?}", info.backend),
            device_type: format!("{:?}", info.device_type),
            tensor: options.tensor.clone(),
        };
        Ok(Self {
            tensor: options.tensor,
            rows,
            cols,
            adapter,
            device,
            prepared: Mutex::new(None),
        })
    }

    /// CAP-436: runs the known-answer Q8_0 vectors through this adapter's GPU kernel.
    ///
    /// # Security
    /// One small bounded job through `PreparedQ8Matvec` (GPU safety GS-2/GS-3 lock and caps);
    /// driver panics are caught. `Err` means the GPU kernel must not be used (NIST SI-6).
    pub(crate) fn known_answer_probe(&self) -> std::result::Result<(), String> {
        let attempted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            nexus_ternary_kernels::mount_probe::check_q8_known_answer(|rows, cols, data, x| {
                let mut prepared = PreparedQ8Matvec::new(&self.adapter, rows, cols, data)?;
                prepared.matvec(x)
            })
        }));
        match attempted {
            Ok(r) => r,
            Err(_) => Err("GPU executor or driver panicked during the known-answer probe".into()),
        }
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        self.tensor == name
    }

    pub(crate) fn device(&self) -> &GpuQ8Device {
        &self.device
    }

    pub(crate) fn clear(&self) -> Result<bool> {
        let mut prepared = self
            .prepared
            .lock()
            .map_err(|_| RuntimeError::InvalidInput("GPU executor lock poisoned".into()))?;
        Ok(prepared.take().is_some())
    }

    pub(crate) fn matvec(&self, file: &NexusFile, x: &[f32], out: &mut [f32]) -> Result<()> {
        if x.len() != self.cols || out.len() != self.rows {
            return Err(RuntimeError::Format(format!(
                "GPU matvec shape mismatch for '{}'",
                self.tensor
            )));
        }
        let mut prepared = self
            .prepared
            .lock()
            .map_err(|_| RuntimeError::InvalidInput("GPU executor lock poisoned".into()))?;
        let attempted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || -> std::result::Result<(), String> {
                if prepared.is_none() {
                    let entry = file
                        .tensor_entry(&self.tensor)
                        .ok_or("GPU tensor disappeared")?;
                    let data = file.tensor_bytes(entry).map_err(|e| e.to_string())?;
                    *prepared = Some(PreparedQ8Matvec::new(
                        &self.adapter,
                        self.rows,
                        self.cols,
                        data,
                    )?);
                }
                prepared
                    .as_mut()
                    .ok_or("GPU preparation failed")?
                    .matvec_into(x, out)
            },
        ));
        match attempted {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                *prepared = None;
                return Err(RuntimeError::InvalidInput(format!(
                    "GPU Q8 execution failed: {e}"
                )));
            }
            Err(_) => {
                *prepared = None;
                return Err(RuntimeError::InvalidInput(
                    "GPU executor or driver panicked".into(),
                ));
            }
        }
        if out.iter().any(|v| !v.is_finite()) {
            *prepared = None;
            return Err(RuntimeError::InvalidInput(
                "GPU Q8 returned invalid output".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::buffer_bytes;
    #[test]
    fn validates_gpu_budget_accounting_and_overflow() {
        assert_eq!(buffer_bytes(3, 32, 102).unwrap(), 104 + 128 + 24 + 16);
        assert!(buffer_bytes(0, 32, 0).is_err());
        assert!(buffer_bytes(3, 31, 102).is_err());
        assert!(buffer_bytes(3, 32, 101).is_err());
        assert!(buffer_bytes(usize::MAX, 32, u64::MAX).is_err());
    }
}
