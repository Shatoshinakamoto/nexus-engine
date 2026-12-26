// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]
// =============================================================================
// File: crates/nexus-ternary-kernels/src/lib.rs
// Purpose: Track 2 1.58-Bit Ternary (-1, 0, +1) Execution Kernels with Absmean
//          quantization and zero-skipping integer addition/subtraction across
//          scalar CPU, SIMD, and WGPU compute shaders (Milestone 3).
// Inputs/Outputs: Quantizes FP32 weight matrices into 2-bit physical storage
//                 (4 weights/byte) and computes matrix-vector products.
// Trust Boundaries: Untrusted weight matrices and input vectors.
// Security Controls:
//   - NIST SP 800-218 PW.4 (Memory Safe Systems Programming).
//   - CWE-20 (Improper Input Validation): Reserved 2-bit code 0b11 is safely
//     mapped to Zero (0) so corrupted bitstreams cannot cause undefined behavior.
//   - CWE-369 (Divide by Zero prevention): Safe handling when alpha == 0.0.
//   - CWE-125 / CWE-787: Strict bounds checks on row/col dimensions and buffer lengths.
// Dependencies: `bytemuck`, `serde`, `serde_json`, `thiserror`, `wgpu`.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// LAT-3: exact AVX2 attention step (delete this line and the file's two call sites in `ops.rs` to remove).
mod attention_fast;
pub mod block_sparse;
// RTM-5/RTM-7 faster CPU kernels; remove this line (and two lines in ops.rs) to drop them.
pub mod fast_kernels;
pub mod gpu_q8;
pub mod gpu_safety;
pub mod grouped;
// NFL-2: native Q4_K / Q5_K / Q6_K / BF16 matvec; remove this line and the NFL-2 arms in nexus-runtime to drop it.
pub mod kquant;
pub mod mount_probe;
pub mod ops;
// BML-14: matrix products with the sums in index order, for latent attention. Its header says how to remove it.
pub mod ordered_product;
// BML-13: kernels for 1 to 8 inputs laid out for the cache (`NEXUS_PANEL_KERNELS=1`, same bits), and the same with
// whole-number arithmetic (`NEXUS_CPU_KERNELS=int16`). Their headers say how to remove them.
pub mod panel;
pub mod panel_int16;
pub mod simd;
pub mod ssm;

pub use block_sparse::{
    axpy_q8_0_block_major, matvec_f16_active_blocks, matvec_f32_active_blocks,
    matvec_q4_0_active_blocks, matvec_q8_0_active_blocks, GATE_BLOCK,
};
pub use grouped::{
    dequantize_grouped_bytes, matmul_packed_bytes, matmul_packed_slice, GroupedTernaryMatrix,
};
pub use ops::{
    dot_f32, f16_to_f32, f32_to_f16, geglu_elementwise, gelu_tanh, gqa_attention_multi_shared,
    gqa_attention_step, gqa_attention_step_paged, gqa_attention_step_paged_ext,
    gqa_attention_step_paged_heads, matvec_f16, matvec_f32, matvec_q4_0, matvec_q8_0,
    moe_topk_select, rmsnorm, rope_apply, rope_inplace, rope_inplace_interleaved,
    rope_inplace_with_factors, silu, softmax_inplace, softmax_with_sink, softplus,
    swiglu_elementwise, AttentionOptions, RopeSpec, SharedPrefixQuery, SHARED_TILE_TOKENS,
};
pub use simd::{active_simd_name, has_avx2, has_neon};
pub use ssm::{mamba2_step, ssm_step, Mamba2Weights, SsmLayerState, SsmWeights};

/// Error types for ternary kernel operations.
#[derive(Debug, Error)]
pub enum TernaryError {
    #[error("Dimension error: rows ({rows}) and cols ({cols}) must be greater than 0")]
    ZeroDimensions { rows: usize, cols: usize },

    #[error("Weight length mismatch: expected {expected} elements, found {found}")]
    WeightLengthMismatch { expected: usize, found: usize },

    #[error("Input vector length mismatch: expected {expected} elements, found {found}")]
    InputLengthMismatch { expected: usize, found: usize },

    #[error("Invalid backend: '{0}'. Supported backends: auto, cpu, simd, wgpu")]
    InvalidBackend(String),

    #[error("Packed bytes length mismatch: expected {expected} bytes, found {found}")]
    PackedBytesMismatch { expected: usize, found: usize },

    #[error("Corrupt weight JSON: {0}")]
    CorruptData(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Execution backend target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Auto,
    Cpu,
    Simd,
    Wgpu,
}

impl std::str::FromStr for Backend {
    type Err = TernaryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "cpu" => Ok(Self::Cpu),
            "simd" => Ok(Self::Simd),
            "wgpu" => Ok(Self::Wgpu),
            other => Err(TernaryError::InvalidBackend(other.to_string())),
        }
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::Cpu => write!(f, "cpu"),
            Self::Simd => write!(f, "simd"),
            Self::Wgpu => write!(f, "wgpu"),
        }
    }
}

/// Discrete 1.58-bit ternary weight states ($W \in \{-1, 0, +1\}$).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i8)]
pub enum TernaryValue {
    /// Negative one (`-1`), encoded as `0b10`.
    NegOne = -1,
    /// Zero (`0`), encoded as `0b00` (skipped during sparse addition/subtraction).
    Zero = 0,
    /// Positive one (`+1`), encoded as `0b01`.
    PosOne = 1,
}

impl TernaryValue {
    /// Encodes a [`TernaryValue`] into its 2-bit physical representation
    /// (`0b00 = 0`, `0b01 = +1`, `0b10 = -1`).
    #[inline(always)]
    pub const fn to_two_bit_code(self) -> u8 {
        match self {
            Self::Zero => 0b00,
            Self::PosOne => 0b01,
            Self::NegOne => 0b10,
        }
    }

    /// Decodes a 2-bit code (`bits & 0b11`) into a [`TernaryValue`].
    ///
    /// # Security
    /// Safely maps reserved code `0b11` to [`TernaryValue::Zero`] (`CWE-20`).
    #[inline(always)]
    pub const fn from_two_bit_code(code: u8) -> Self {
        // SECURITY: Mask to 2 bits and map reserved 0b11 safely to Zero (CWE-20).
        match code & 0b11 {
            0b01 => Self::PosOne,
            0b10 => Self::NegOne,
            _ => Self::Zero,
        }
    }
}

/// Packed 2-bit ternary weight matrix representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizedTernaryMatrix {
    /// Number of matrix rows.
    pub rows: usize,
    /// Number of matrix columns.
    pub cols: usize,
    /// Absmean scaling factor $\alpha = \frac{1}{N} \sum |W_{ij}|$.
    pub alpha: f64,
    /// 2-bit packed weight bytes (4 weights per byte).
    pub packed_bytes: Vec<u8>,
}

impl QuantizedTernaryMatrix {
    /// Quantizes a float matrix of shape `[rows, cols]` using Absmean scaling.
    ///
    /// # Mathematical Formulation
    /// $$\alpha = \frac{1}{N}\sum_{i,j} |W_{ij}|, \quad \tilde{W}_{ij} = \text{Clip}\left(\text{Round}\left(\frac{W_{ij}}{\alpha}\right), -1, +1\right)$$
    ///
    /// # Security Controls
    /// - CWE-369: Safe handling when $\alpha = 0.0$ (all-zero matrix) without division by zero.
    /// - CWE-125 / CWE-787: Validates input length matches `rows * cols`.
    pub fn quantize(rows: usize, cols: usize, weights: &[f32]) -> Result<Self, TernaryError> {
        if rows == 0 || cols == 0 {
            return Err(TernaryError::ZeroDimensions { rows, cols });
        }

        let n = rows
            .checked_mul(cols)
            .ok_or(TernaryError::WeightLengthMismatch {
                expected: usize::MAX,
                found: weights.len(),
            })?;

        if weights.len() != n {
            return Err(TernaryError::WeightLengthMismatch {
                expected: n,
                found: weights.len(),
            });
        }

        // Calculate Absmean alpha: (1/N) * sum(|W_ij|)
        let sum_abs: f64 = weights.iter().map(|&w| (w as f64).abs()).sum();
        let alpha = sum_abs / (n as f64);

        let byte_count = n.div_ceil(4);
        let mut packed_bytes = vec![0u8; byte_count];

        // SECURITY: If alpha == 0.0 (all zeros), all quantized weights are Zero (0b00) (CWE-369).
        if alpha > 0.0 {
            let inv_alpha = 1.0 / alpha;
            for (i, &w) in weights.iter().enumerate() {
                let scaled = (w as f64) * inv_alpha;
                let rounded = scaled.round();
                let clipped = rounded.clamp(-1.0, 1.0) as i8;

                let val = match clipped {
                    1 => TernaryValue::PosOne,
                    -1 => TernaryValue::NegOne,
                    _ => TernaryValue::Zero,
                };

                let byte_idx = i / 4;
                let slot = (i % 4) as u8;
                packed_bytes[byte_idx] |= val.to_two_bit_code() << (slot * 2);
            }
        }

        Ok(Self {
            rows,
            cols,
            alpha,
            packed_bytes,
        })
    }

    /// Retrieves the decoded [`TernaryValue`] at linear index `idx`.
    #[inline(always)]
    pub fn get_value(&self, idx: usize) -> TernaryValue {
        let byte_idx = idx / 4;
        if byte_idx < self.packed_bytes.len() {
            let slot = (idx % 4) as u8;
            let code = (self.packed_bytes[byte_idx] >> (slot * 2)) & 0b11;
            TernaryValue::from_two_bit_code(code)
        } else {
            TernaryValue::Zero
        }
    }

    /// Performs zero-skipping matrix-vector multiplication $y = \alpha \times (\tilde{W} \times x)$.
    pub fn matmul(&self, x: &[f32], backend: Backend) -> Result<Vec<f32>, TernaryError> {
        if x.len() != self.cols {
            return Err(TernaryError::InputLengthMismatch {
                expected: self.cols,
                found: x.len(),
            });
        }

        match backend {
            Backend::Cpu => Ok(self.matmul_cpu(x)),
            Backend::Simd => Ok(self.matmul_simd(x)),
            Backend::Wgpu => {
                // Try WGPU; fallback to SIMD if no GPU adapter is present
                match self.matmul_wgpu(x) {
                    Ok(y) => Ok(y),
                    Err(e) => {
                        eprintln!("WGPU unavailable ({}), falling back to CPU SIMD", e);
                        Ok(self.matmul_simd(x))
                    }
                }
            }
            // This one-shot API recreates a device, pipeline and buffers on
            // every GPU call. A fixed size threshold cannot account for that
            // cost or distinguish hardware from software adapters. Prefer SIMD
            // until a reusable, measured GPU executor is available here.
            Backend::Auto => Ok(self.matmul_simd(x)),
        }
    }

    /// Scalar CPU execution with zero-skipping integer addition/subtraction.
    pub fn matmul_cpu(&self, x: &[f32]) -> Vec<f32> {
        let mut y = vec![0.0f32; self.rows];
        let alpha = self.alpha as f32;

        if alpha == 0.0 {
            return y;
        }

        for (r, output) in y.iter_mut().enumerate() {
            let mut accum = 0.0f32;
            let row_offset = r * self.cols;

            for (c, &input) in x[..self.cols].iter().enumerate() {
                let idx = row_offset + c;
                let byte_idx = idx / 4;
                let slot = (idx % 4) as u8;
                let code = (self.packed_bytes[byte_idx] >> (slot * 2)) & 0b11;

                // Zero-skipping: 0b01 adds, 0b10 subtracts, 0b00/0b11 skip.
                if code == 0b01 {
                    accum += input;
                } else if code == 0b10 {
                    accum -= input;
                }
            }

            *output = accum * alpha;
        }

        y
    }

    /// Portable SIMD execution with multi-lane accumulation and tail handling.
    pub fn matmul_simd(&self, x: &[f32]) -> Vec<f32> {
        let mut y = vec![0.0f32; self.rows];
        let alpha = self.alpha as f32;

        if alpha == 0.0 {
            return y;
        }

        let cols = self.cols;

        // Check if rows are 4-aligned in physical storage
        if cols & 3 == 0 {
            // Fast aligned path: each row starts on a byte boundary
            for (r, output) in y.iter_mut().enumerate() {
                let byte_row_start = (r * cols) / 4;
                let mut accum0 = 0.0f32;
                let mut accum1 = 0.0f32;
                let mut accum2 = 0.0f32;
                let mut accum3 = 0.0f32;

                let num_bytes = cols / 4;
                for b in 0..num_bytes {
                    let byte_val = self.packed_bytes[byte_row_start + b];
                    let c0 = b * 4;

                    let s0 = byte_val & 0b11;
                    let s1 = (byte_val >> 2) & 0b11;
                    let s2 = (byte_val >> 4) & 0b11;
                    let s3 = (byte_val >> 6) & 0b11;

                    if s0 == 0b01 {
                        accum0 += x[c0];
                    } else if s0 == 0b10 {
                        accum0 -= x[c0];
                    }
                    if s1 == 0b01 {
                        accum1 += x[c0 + 1];
                    } else if s1 == 0b10 {
                        accum1 -= x[c0 + 1];
                    }
                    if s2 == 0b01 {
                        accum2 += x[c0 + 2];
                    } else if s2 == 0b10 {
                        accum2 -= x[c0 + 2];
                    }
                    if s3 == 0b01 {
                        accum3 += x[c0 + 3];
                    } else if s3 == 0b10 {
                        accum3 -= x[c0 + 3];
                    }
                }

                *output = ((accum0 + accum1) + (accum2 + accum3)) * alpha;
            }
        } else {
            // Generic path for arbitrary prime / odd column widths
            for (r, output) in y.iter_mut().enumerate() {
                let row_offset = r * cols;
                let mut accum0 = 0.0f32;
                let mut accum1 = 0.0f32;
                let mut accum2 = 0.0f32;
                let mut accum3 = 0.0f32;

                let mut c = 0;
                while c + 4 <= cols {
                    let v0 = self.get_value(row_offset + c);
                    let v1 = self.get_value(row_offset + c + 1);
                    let v2 = self.get_value(row_offset + c + 2);
                    let v3 = self.get_value(row_offset + c + 3);

                    if v0 == TernaryValue::PosOne {
                        accum0 += x[c];
                    } else if v0 == TernaryValue::NegOne {
                        accum0 -= x[c];
                    }
                    if v1 == TernaryValue::PosOne {
                        accum1 += x[c + 1];
                    } else if v1 == TernaryValue::NegOne {
                        accum1 -= x[c + 1];
                    }
                    if v2 == TernaryValue::PosOne {
                        accum2 += x[c + 2];
                    } else if v2 == TernaryValue::NegOne {
                        accum2 -= x[c + 2];
                    }
                    if v3 == TernaryValue::PosOne {
                        accum3 += x[c + 3];
                    } else if v3 == TernaryValue::NegOne {
                        accum3 -= x[c + 3];
                    }
                    c += 4;
                }

                while c < cols {
                    let v = self.get_value(row_offset + c);
                    if v == TernaryValue::PosOne {
                        accum0 += x[c];
                    } else if v == TernaryValue::NegOne {
                        accum0 -= x[c];
                    }
                    c += 1;
                }

                *output = ((accum0 + accum1) + (accum2 + accum3)) * alpha;
            }
        }

        y
    }

    /// WGPU compute pipeline execution on the default adapter. The higher-level
    /// [`Self::matmul`] may fall back to CPU; this method returns errors instead.
    pub fn matmul_wgpu(&self, x: &[f32]) -> Result<Vec<f32>, String> {
        // SECURITY (GPU safety GS-1): primary backends only, never the OpenGL backend.
        let instance = gpu_safety::instance();
        // MDC-7 (wgpu 0.20 -> 30): `RequestAdapterOptions` gained `apply_limit_buckets`, and
        // `request_adapter` now returns a `Result` (a fallback adapter can still exist). `apply_limit_buckets` is
        // `true` unconditionally because NEXUS is trusted native code (GS-6: hardware adapters only), and
        // `force_fallback_adapter: false` keeps software rasterizers out.
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: None,
            force_fallback_adapter: false,
            apply_limit_buckets: true,
        }))
        .map_err(|e| format!("no compatible WGPU adapter: {e}"))?;
        self.matmul_wgpu_on_adapter(x, &adapter)
    }

    /// Runs the ternary matvec on exactly the provided WGPU adapter, without CPU fallback.
    /// This kernel uses one global scale and is not the native model runtime's
    /// grouped-ternary implementation. It does not establish model GPU support.
    pub fn matmul_wgpu_on_adapter(
        &self,
        x: &[f32],
        adapter: &wgpu::Adapter,
    ) -> Result<Vec<f32>, String> {
        let elements = self
            .rows
            .checked_mul(self.cols)
            .ok_or("Matrix size overflow")?;
        if self.rows == 0 || self.cols == 0 || x.len() != self.cols {
            return Err("Invalid matrix or input dimensions".to_string());
        }
        // SECURITY (GS-3, GS-6): bounded GPU job on a hardware adapter only, so the display GPU is never starved.
        gpu_safety::check_submission(self.rows, self.cols)?;
        if !gpu_safety::is_hardware(&adapter.get_info()) {
            return Err("GPU work runs only on hardware adapters".to_string());
        }
        // SECURITY (GS-2): one NEXUS GPU job at a time, held until the readback ends.
        let _gpu = gpu_safety::lock();
        // WGSL indexing uses u32, including the flattened row offset.
        if elements > u32::MAX as usize {
            return Err("Matrix exceeds GPU u32 indexing limit".to_string());
        }
        let packed_len = elements.div_ceil(4);
        if self.packed_bytes.len() != packed_len
            || !self.alpha.is_finite()
            || !(self.alpha as f32).is_finite()
        {
            return Err("Invalid packed matrix or scale".to_string());
        }
        let limits = adapter.limits();
        let packed_size = packed_len
            .div_ceil(4)
            .checked_mul(4)
            .ok_or("Packed size overflow")?;
        let input_size = self.cols.checked_mul(4).ok_or("Input size overflow")?;
        let output_size = self.rows.checked_mul(4).ok_or("Output size overflow")?;
        let max_buffer = limits
            .max_buffer_size
            .min(limits.max_storage_buffer_binding_size);
        if [packed_size, input_size, output_size]
            .iter()
            .any(|&n| n as u64 > max_buffer)
            || (self.rows as u64).div_ceil(64)
                > u64::from(limits.max_compute_workgroups_per_dimension)
        {
            return Err("Matrix exceeds GPU buffer or dispatch limits".to_string());
        }

        // MDC-7 (wgpu 0.20 -> 30): single-arg `request_device`; descriptor gains experimental_features/memory_hints/trace.
        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("nexus-ternary-device"),
            required_features: wgpu::Features::empty(),
            // SECURITY (GS-5): downlevel limits raised only for buffer sizes and workgroup counts.
            required_limits: gpu_safety::device_limits(adapter),
            experimental_features: wgpu::ExperimentalFeatures::disabled(),
            memory_hints: wgpu::MemoryHints::Performance,
            trace: wgpu::Trace::Off,
        }))
        .map_err(|e| format!("WGPU request_device failed: {}", e))?;
        let device_limits = device.limits();
        let max_buffer = device_limits
            .max_buffer_size
            .min(device_limits.max_storage_buffer_binding_size);
        if [packed_size, input_size, output_size]
            .iter()
            .any(|&n| n as u64 > max_buffer)
            || (self.rows as u64).div_ceil(64)
                > u64::from(device_limits.max_compute_workgroups_per_dimension)
        {
            return Err("Matrix exceeds requested device limits".to_string());
        }

        // Prepare WGSL Shader
        let shader_code = r#"
            struct Uniforms {
                rows: u32,
                cols: u32,
                alpha: f32,
                _pad: u32,
            };

            @group(0) @binding(0) var<uniform> u: Uniforms;
            @group(0) @binding(1) var<storage, read> packed_bytes: array<u32>;
            @group(0) @binding(2) var<storage, read> x: array<f32>;
            @group(0) @binding(3) var<storage, read_write> y: array<f32>;

            @compute @workgroup_size(64)
            fn main(@builtin(global_invocation_id) global_id: vec3<u32>) {
                let r = global_id.x;
                if (r >= u.rows) {
                    return;
                }
                var accum: f32 = 0.0;
                let row_offset = r * u.cols;
                for (var c: u32 = 0u; c < u.cols; c = c + 1u) {
                    let idx = row_offset + c;
                    let byte_idx = idx / 4u;
                    let slot = idx % 4u;
                    let word_idx = byte_idx / 4u;
                    let byte_in_word = byte_idx % 4u;
                    let word = packed_bytes[word_idx];
                    let b = (word >> (byte_in_word * 8u)) & 255u;
                    let code = (b >> (slot * 2u)) & 3u;
                    if (code == 1u) {
                        accum = accum + x[c];
                    } else if (code == 2u) {
                        accum = accum - x[c];
                    }
                }
                y[r] = accum * u.alpha;
            }
        "#;

        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("nexus-ternary-shader"),
            source: wgpu::ShaderSource::Wgsl(shader_code.into()),
        });

        // Pack bytes into u32 words for WGSL alignment
        let u32_count = self.packed_bytes.len().div_ceil(4);
        let mut u32_packed = vec![0u32; u32_count];
        for (i, &b) in self.packed_bytes.iter().enumerate() {
            let word_idx = i / 4;
            let byte_in_word = i % 4;
            u32_packed[word_idx] |= (b as u32) << (byte_in_word * 8);
        }

        use wgpu::util::DeviceExt;

        #[repr(C)]
        #[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
        struct Uniforms {
            rows: u32,
            cols: u32,
            alpha: f32,
            _pad: u32,
        }

        let uniforms_data = Uniforms {
            rows: self.rows as u32,
            cols: self.cols as u32,
            alpha: self.alpha as f32,
            _pad: 0,
        };
        let uniform_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("uniforms_buf"),
            contents: bytemuck::bytes_of(&uniforms_data),
            usage: wgpu::BufferUsages::UNIFORM,
        });

        let weights_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("weights_buf"),
            contents: bytemuck::cast_slice(&u32_packed),
            usage: wgpu::BufferUsages::STORAGE,
        });

        let x_buf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("x_buf"),
            contents: bytemuck::cast_slice(x),
            usage: wgpu::BufferUsages::STORAGE,
        });

        let output_size = (self.rows * std::mem::size_of::<f32>()) as u64;
        let y_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("y_buf"),
            size: output_size.max(4),
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
            mapped_at_creation: false,
        });

        let staging_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("staging_buf"),
            size: output_size.max(4),
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let compute_pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("nexus-ternary-pipeline"),
            layout: None,
            module: &shader,
            entry_point: Some("main"),
            compilation_options: Default::default(),
            cache: None,
        });

        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("nexus-ternary-bind-group"),
            layout: &compute_pipeline.get_bind_group_layout(0),
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: uniform_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: weights_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: x_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: y_buf.as_entire_binding(),
                },
            ],
        });

        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("compute-encoder"),
        });

        {
            let mut compute_pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("ternary-compute-pass"),
                timestamp_writes: None,
            });
            compute_pass.set_pipeline(&compute_pipeline);
            compute_pass.set_bind_group(0, &bind_group, &[]);
            let workgroups = (self.rows as u32).div_ceil(64);
            compute_pass.dispatch_workgroups(workgroups.max(1), 1, 1);
        }

        encoder.copy_buffer_to_buffer(&y_buf, 0, &staging_buf, 0, output_size.max(4));
        queue.submit(Some(encoder.finish()));

        let buffer_slice = staging_buf.slice(..);
        let (sender, receiver) = std::sync::mpsc::channel();
        buffer_slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = sender.send(res);
        });
        // SECURITY (GS-4): bounded wait; a hung or reset device is released instead of held forever.
        gpu_safety::wait_for_map(&device, &receiver, gpu_safety::SUBMISSION_TIMEOUT)?;

        let data = buffer_slice
            .get_mapped_range()
            .map_err(|e| format!("GPU readback map failed: {e}"))?;
        let result: &[f32] = bytemuck::cast_slice(&data[..output_size as usize]);
        let vec = result.to_vec();
        drop(data);
        staging_buf.unmap();

        Ok(vec)
    }
}

// Module tests
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ternary_two_bit_roundtrip() {
        for v in [
            TernaryValue::NegOne,
            TernaryValue::Zero,
            TernaryValue::PosOne,
        ] {
            assert_eq!(TernaryValue::from_two_bit_code(v.to_two_bit_code()), v);
        }
        assert_eq!(TernaryValue::from_two_bit_code(0b11), TernaryValue::Zero);
    }

    #[test]
    fn test_quantize_analytical_2x4() {
        let w = [1.0f32, 0.0, -1.0, 1.0, 0.0, -1.0, 0.0, 0.0];
        let q = QuantizedTernaryMatrix::quantize(2, 4, &w).unwrap();
        assert!((q.alpha - 0.5).abs() < 1e-5);
        assert_eq!(q.packed_bytes.len(), 2);
    }

    #[test]
    fn test_matmul_exact() {
        let w = [1.0f32, 0.0, -1.0, 1.0, 0.0, -1.0, 0.0, 1.0];
        let x = [2.0f32, 3.0, 4.0, 5.0];
        let q = QuantizedTernaryMatrix::quantize(2, 4, &w).unwrap();

        let y_cpu = q.matmul(&x, Backend::Cpu).unwrap();
        assert!((y_cpu[0] - 1.875).abs() < 1e-4);
        assert!((y_cpu[1] - 1.25).abs() < 1e-4);

        let y_simd = q.matmul(&x, Backend::Simd).unwrap();
        assert!((y_simd[0] - 1.875).abs() < 1e-4);
        assert!((y_simd[1] - 1.25).abs() < 1e-4);
    }

    #[test]
    fn auto_matches_simd_for_oneshot_matrix() {
        let rows = 32;
        let cols = 64;
        let weights: Vec<f32> = (0..rows * cols)
            .map(|i| (i as i32 % 3 - 1) as f32)
            .collect();
        let input: Vec<f32> = (0..cols).map(|i| i as f32 / 17.0).collect();
        let matrix = QuantizedTernaryMatrix::quantize(rows, cols, &weights).unwrap();
        assert_eq!(
            matrix.matmul(&input, Backend::Auto).unwrap(),
            matrix.matmul_simd(&input)
        );
    }

    #[test]
    fn test_all_zero_matrix() {
        let w = [0.0f32; 16];
        let x = [1.0f32, 2.0, 3.0, 4.0];
        let q = QuantizedTernaryMatrix::quantize(4, 4, &w).unwrap();
        assert_eq!(q.alpha, 0.0);

        let y = q.matmul(&x, Backend::Cpu).unwrap();
        assert_eq!(y, vec![0.0, 0.0, 0.0, 0.0]);
    }

    #[test]
    fn test_scalar_and_simd_match_decoded_reference_for_aligned_and_odd_rows() {
        for cols in [1, 3, 4, 5, 8, 13] {
            let rows = 5;
            let weights: Vec<f32> = (0..rows * cols)
                .map(|i| (i as i32 % 7 - 3) as f32)
                .collect();
            let x: Vec<f32> = (0..cols).map(|i| (i as f32 - 2.0) * 0.5).collect();
            let q = QuantizedTernaryMatrix::quantize(rows, cols, &weights).unwrap();
            assert_eq!(q.packed_bytes.len(), (rows * cols).div_ceil(4));
            let expected: Vec<f32> = (0..rows)
                .map(|r| {
                    let sum: f32 = x
                        .iter()
                        .enumerate()
                        .map(|(c, &value)| q.get_value(r * cols + c) as i8 as f32 * value)
                        .sum();
                    sum * q.alpha as f32
                })
                .collect();
            for actual in [q.matmul_cpu(&x), q.matmul_simd(&x)] {
                for (got, want) in actual.iter().zip(&expected) {
                    assert!((got - want).abs() < 1e-4, "cols={cols}: {got} != {want}");
                }
            }
        }
    }

    #[test]
    fn test_prime_dimensions() {
        let rows = 7;
        let cols = 13;
        let w: Vec<f32> = (0..91).map(|i| ((i % 3) - 1) as f32).collect();
        let x: Vec<f32> = (0..13).map(|i| (i + 1) as f32 * 0.5).collect();

        let q = QuantizedTernaryMatrix::quantize(rows, cols, &w).unwrap();
        let y_cpu = q.matmul(&x, Backend::Cpu).unwrap();
        let y_simd = q.matmul(&x, Backend::Simd).unwrap();

        for i in 0..rows {
            assert!((y_cpu[i] - y_simd[i]).abs() < 1e-4);
        }
    }
}
