//! Experimental Q8_0 WGPU matvec primitive used by diagnostics and optional
//! single-tensor hybrid model inference.
//! Security: CWE-125 and CWE-400: validate buffer sizes and WGPU device limits.
//!
//! The caller chooses the adapter explicitly. Errors never fall back to the CPU.
//! Prepared matrices keep a device, pipeline, weights and buffers across calls.
//! This primitive is not full-model or multi-GPU execution.

use std::borrow::Cow;
use wgpu::util::DeviceExt;

const SHADER: &str = include_str!("q8_matvec.wgsl");

#[derive(Debug, Clone, Copy)]
struct Layout {
    rows: u32,
    cols: u32,
    blocks_per_row: u32,
    row_bytes: u32,
    data_bytes: usize,
    padded_bytes: usize,
    input_bytes: usize,
    output_bytes: usize,
}

fn validate_layout(
    rows: usize,
    cols: usize,
    data_len: usize,
    input_len: usize,
) -> Result<Layout, String> {
    if rows == 0 || cols == 0 || cols & 31 != 0 || input_len != cols {
        return Err("Invalid Q8_0 dimensions or input length".to_string());
    }
    let blocks = cols / 32;
    let row_bytes = blocks.checked_mul(34).ok_or("Q8_0 row byte overflow")?;
    let data_bytes = rows
        .checked_mul(row_bytes)
        .ok_or("Q8_0 byte length overflow")?;
    if data_len < data_bytes {
        return Err("Q8_0 data is too short".to_string());
    }
    // The shader's flattened byte offsets and dimensions are u32.
    if data_bytes > u32::MAX as usize || rows > u32::MAX as usize || cols > u32::MAX as usize {
        return Err("Q8_0 dimensions exceed GPU u32 indexing".to_string());
    }
    let padded_bytes = data_bytes
        .div_ceil(4)
        .checked_mul(4)
        .ok_or("Q8_0 padding overflow")?;
    let input_bytes = cols.checked_mul(4).ok_or("Q8_0 input size overflow")?;
    let output_bytes = rows.checked_mul(4).ok_or("Q8_0 output size overflow")?;
    Ok(Layout {
        rows: rows as u32,
        cols: cols as u32,
        blocks_per_row: blocks as u32,
        row_bytes: row_bytes as u32,
        data_bytes,
        padded_bytes,
        input_bytes,
        output_bytes,
    })
}

fn padded_weights(data: &[u8], layout: Layout) -> Cow<'_, [u8]> {
    let bytes = &data[..layout.data_bytes];
    if layout.data_bytes == layout.padded_bytes {
        Cow::Borrowed(bytes)
    } else {
        let mut padded = vec![0u8; layout.padded_bytes];
        padded[..layout.data_bytes].copy_from_slice(bytes);
        Cow::Owned(padded)
    }
}

/// Shared WGPU device, queue, and compiled `q8-matvec` pipeline (`HWOPT-14`).
/// Lets callers upload multiple Q8_0 matrices without calling `adapter.request_device()`
/// or recompiling WGSL per tensor. Note (`GS-4`): on readback timeout, drop this handle
/// (and all matrices sharing it) to release the GPU device cleanly.
pub struct SharedQ8Device {
    device: wgpu::Device,
    queue: wgpu::Queue,
    pipeline: wgpu::ComputePipeline,
    max_storage: u64,
    max_workgroups_per_dim: u32,
}

impl SharedQ8Device {
    pub fn new(adapter: &wgpu::Adapter) -> Result<std::sync::Arc<Self>, String> {
        if cfg!(target_endian = "big") {
            return Err("Q8_0 GPU matvec currently requires a little-endian host".to_string());
        }
        if !crate::gpu_safety::is_hardware(&adapter.get_info()) {
            return Err("GPU work runs only on hardware adapters".to_string());
        }
        let _gpu = crate::gpu_safety::lock();
        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("nexus-q8-shared-device"),
            required_features: wgpu::Features::empty(),
            required_limits: crate::gpu_safety::device_limits(adapter),
            experimental_features: wgpu::ExperimentalFeatures::disabled(),
            memory_hints: wgpu::MemoryHints::Performance,
            trace: wgpu::Trace::Off,
        }))
        .map_err(|e| format!("WGPU request_device failed: {e}"))?;
        let limits = device.limits();
        let max_storage = limits
            .max_buffer_size
            .min(limits.max_storage_buffer_binding_size);
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("q8-matvec"),
            source: wgpu::ShaderSource::Wgsl(SHADER.into()),
        });
        let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("q8-matvec-pipeline"),
            layout: None,
            module: &shader,
            entry_point: Some("main"),
            compilation_options: Default::default(),
            cache: None,
        });
        Ok(std::sync::Arc::new(Self {
            device,
            queue,
            pipeline,
            max_storage,
            max_workgroups_per_dim: limits.max_compute_workgroups_per_dimension,
        }))
    }
}

/// A prepared Q8 matrix and its GPU resources, reusable for multiple inputs.
///
/// Each call still uploads its input and synchronously reads back its output.
/// Dropping this object releases its GPU buffers; dropping the underlying
/// [`SharedQ8Device`] releases the device and pipeline.
pub struct PreparedQ8Matvec {
    layout: Layout,
    shared: std::sync::Arc<SharedQ8Device>,
    input: wgpu::Buffer,
    output: wgpu::Buffer,
    staging: wgpu::Buffer,
    group: wgpu::BindGroup,
}

impl PreparedQ8Matvec {
    /// Upload a matrix and prepare the pipeline once, without CPU fallback.
    pub fn new(
        adapter: &wgpu::Adapter,
        rows: usize,
        cols: usize,
        data: &[u8],
    ) -> Result<Self, String> {
        let shared = SharedQ8Device::new(adapter)?;
        Self::new_shared(&shared, rows, cols, data)
    }

    /// Upload a matrix onto an already-initialized [`SharedQ8Device`] (`HWOPT-14`),
    /// avoiding repeated `request_device()` calls and WGSL recompilation.
    pub fn new_shared(
        shared: &std::sync::Arc<SharedQ8Device>,
        rows: usize,
        cols: usize,
        data: &[u8],
    ) -> Result<Self, String> {
        let layout = validate_layout(rows, cols, data.len(), cols)?;
        crate::gpu_safety::check_submission(rows, cols)?;
        if [layout.padded_bytes, layout.input_bytes, layout.output_bytes]
            .iter()
            .any(|&n| n as u64 > shared.max_storage)
            || rows.div_ceil(64) as u64 > u64::from(shared.max_workgroups_per_dim)
        {
            return Err("Q8_0 matrix exceeds GPU buffer or dispatch limits".to_string());
        }
        let _gpu = crate::gpu_safety::lock();
        let device = &shared.device;

        // WGSL reads little-endian u32 words. Borrow whole bytes when already
        // padded; otherwise copy once and zero the last word's unused bytes.
        let packed = padded_weights(data, layout);
        #[repr(C)]
        #[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
        struct Params {
            rows: u32,
            cols: u32,
            blocks_per_row: u32,
            row_bytes: u32,
        }
        let params = Params {
            rows: layout.rows,
            cols: layout.cols,
            blocks_per_row: layout.blocks_per_row,
            row_bytes: layout.row_bytes,
        };
        let uniform = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("q8-params"),
            contents: bytemuck::bytes_of(&params),
            usage: wgpu::BufferUsages::UNIFORM,
        });
        let weights = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("q8-weights"),
            contents: packed.as_ref(),
            usage: wgpu::BufferUsages::STORAGE,
        });
        let input = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("q8-input"),
            size: layout.input_bytes as u64,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let output = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("q8-output"),
            size: layout.output_bytes as u64,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
            mapped_at_creation: false,
        });
        let staging = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("q8-readback"),
            size: layout.output_bytes as u64,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("q8-matvec-bindings"),
            layout: &shared.pipeline.get_bind_group_layout(0),
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: uniform.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: weights.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: input.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: output.as_entire_binding(),
                },
            ],
        });
        Ok(Self {
            layout,
            shared: std::sync::Arc::clone(shared),
            input,
            output,
            staging,
            group,
        })
    }

    /// Upload an input, execute and synchronously read back the result.
    pub fn matvec(&mut self, x: &[f32]) -> Result<Vec<f32>, String> {
        let mut output = vec![0.0; self.layout.rows as usize];
        self.matvec_into(x, &mut output)?;
        Ok(output)
    }

    /// Reuse the caller's output allocation for synchronous readback.
    pub fn matvec_into(&mut self, x: &[f32], result: &mut [f32]) -> Result<(), String> {
        if x.len() != self.layout.cols as usize || result.len() != self.layout.rows as usize {
            return Err("Invalid Q8_0 input or output length".to_string());
        }
        let device = &self.shared.device;
        let queue = &self.shared.queue;
        let layout = self.layout;
        let output = &self.output;
        let staging = &self.staging;
        let pipeline = &self.shared.pipeline;
        let group = &self.group;
        // SECURITY (GS-2): one NEXUS GPU job at a time, from upload to readback.
        let _gpu = crate::gpu_safety::lock();
        queue.write_buffer(&self.input, 0, bytemuck::cast_slice(x));
        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("q8-matvec-encoder"),
        });
        {
            let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("q8-matvec-pass"),
                timestamp_writes: None,
            });
            pass.set_pipeline(pipeline);
            pass.set_bind_group(0, group, &[]);
            pass.dispatch_workgroups(layout.rows.div_ceil(64), 1, 1);
        }
        encoder.copy_buffer_to_buffer(output, 0, staging, 0, layout.output_bytes as u64);
        queue.submit(Some(encoder.finish()));
        let slice = staging.slice(..);
        let (sender, receiver) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |result| {
            let _ = sender.send(result);
        });
        // SECURITY (GS-4): bounded wait instead of Maintain::Wait; on timeout the caller drops this matrix and
        // with it the device, which releases the GPU.
        crate::gpu_safety::wait_for_map(device, &receiver, crate::gpu_safety::SUBMISSION_TIMEOUT)
            .map_err(|e| format!("Q8_0: {e}"))?;
        // MDC-7 (wgpu 30): `get_mapped_range()` returns `Result<BufferView, MapRangeError>` instead of a view.
        let mapped = slice
            .get_mapped_range()
            .map_err(|e| format!("Q8_0 readback map failed: {e}"))?;
        let readback = bytemuck::try_cast_slice::<u8, f32>(&mapped)
            .map(|values| result.copy_from_slice(values))
            .map_err(|e| format!("Q8_0 readback alignment: {e}"));
        drop(mapped);
        staging.unmap();
        readback
    }
}

/// One-shot compatibility wrapper. Device setup and weight upload are included.
pub fn matvec_q8_0_wgpu_on_adapter(
    adapter: &wgpu::Adapter,
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
) -> Result<Vec<f32>, String> {
    validate_layout(rows, cols, data.len(), x.len())?;
    PreparedQ8Matvec::new(adapter, rows, cols, data)?.matvec(x)
}

#[cfg(test)]
mod tests {
    use super::validate_layout;

    #[test]
    #[ignore = "requires a real WGPU hardware adapter"]
    fn prepared_q8_reuses_resources_for_distinct_inputs() {
        let adapters = crate::gpu_safety::enumerate_adapters().unwrap();
        let adapter = adapters
            .iter()
            .find(|adapter| {
                matches!(
                    adapter.get_info().device_type,
                    wgpu::DeviceType::DiscreteGpu
                        | wgpu::DeviceType::IntegratedGpu
                        | wgpu::DeviceType::VirtualGpu
                )
            })
            .expect("hardware WGPU adapter required");
        // Three 34-byte rows exercise half-word offsets and final padding.
        let mut data = Vec::new();
        for block in 0..3 {
            data.extend_from_slice(&[0x00, 0x3c]); // f16 scale = 1
            for i in 0..32 {
                data.push(((i + block) % 11 - 5_i32) as i8 as u8);
            }
        }
        let mut prepared = super::PreparedQ8Matvec::new(adapter, 3, 32, &data).unwrap();
        assert!(prepared.matvec(&[0.0; 31]).is_err());
        assert!(prepared.matvec_into(&[0.0; 32], &mut [0.0; 2]).is_err());
        for factor in [1.0, -0.5, 0.0, 1.0] {
            let x: Vec<f32> = (0..32).map(|i| (i as f32 - 15.0) * factor / 16.0).collect();
            let mut cpu = vec![0.0; 3];
            crate::matvec_q8_0(3, 32, &data, &x, &mut cpu).unwrap();
            let gpu = prepared.matvec(&x).unwrap();
            let mut reused_output = [0.0; 3];
            prepared.matvec_into(&x, &mut reused_output).unwrap();
            for (a, b) in cpu.iter().zip(gpu.iter()) {
                assert!((a - b).abs() <= 1e-3, "CPU {a}, GPU {b}");
            }
            assert_eq!(gpu, reused_output);
        }
    }

    #[test]
    fn weights_are_borrowed_or_zero_padded_without_extra_source_bytes() {
        let source: Vec<u8> = (0..140).collect();
        let aligned = validate_layout(2, 32, source.len(), 32).unwrap();
        let aligned_data = super::padded_weights(&source, aligned);
        assert!(matches!(aligned_data, std::borrow::Cow::Borrowed(_)));
        assert_eq!(aligned_data.as_ref(), &source[..68]);

        let unaligned = validate_layout(3, 32, source.len(), 32).unwrap();
        let padded = super::padded_weights(&source, unaligned);
        assert!(matches!(padded, std::borrow::Cow::Owned(_)));
        assert_eq!(&padded[..102], &source[..102]);
        assert_eq!(&padded[102..], &[0, 0]);
    }

    #[test]
    fn q8_layout_checks_dimensions_lengths_and_overflow() {
        let layout = validate_layout(3, 32, 102, 32).unwrap();
        assert_eq!(layout.row_bytes, 34);
        assert_eq!(layout.padded_bytes, 104);
        assert!(validate_layout(0, 32, 0, 32).is_err());
        assert!(validate_layout(3, 31, 102, 31).is_err());
        assert!(validate_layout(3, 32, 101, 32).is_err());
        assert!(validate_layout(3, 32, 102, 31).is_err());
        assert!(validate_layout(usize::MAX, 32, usize::MAX, 32).is_err());
    }
}
