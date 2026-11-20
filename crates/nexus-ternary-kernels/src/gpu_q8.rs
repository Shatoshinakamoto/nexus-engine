//! Experimental standalone Q8_0 WGPU matvec. Not wired to model inference.
//! Security: CWE-125 and CWE-400: validate buffer sizes and WGPU device limits.
//!
//! The caller chooses the adapter explicitly. Errors never fall back to the CPU.
//! This simple implementation uploads weights for each call; it is not an
//! optimized residency or multi-GPU backend.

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

/// Experimental strict GPU Q8_0 matvec against the selected adapter. No fallback.
///
/// Weights are copied to the device per call; oversized buffers and malformed
/// dimensions are rejected. This API does not enable `.nexus` model inference.
pub fn matvec_q8_0_wgpu_on_adapter(
    adapter: &wgpu::Adapter,
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
) -> Result<Vec<f32>, String> {
    let layout = validate_layout(rows, cols, data.len(), x.len())?;
    if cfg!(target_endian = "big") {
        return Err("Q8_0 GPU matvec currently requires a little-endian host".to_string());
    }
    let (device, queue) = pollster::block_on(adapter.request_device(
        &wgpu::DeviceDescriptor {
            label: Some("nexus-q8-diagnostic-device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::default(),
        },
        None,
    ))
    .map_err(|e| format!("WGPU request_device failed: {e}"))?;
    let limits = device.limits();
    let max_storage = limits
        .max_buffer_size
        .min(u64::from(limits.max_storage_buffer_binding_size));
    if [layout.padded_bytes, layout.input_bytes, layout.output_bytes]
        .iter()
        .any(|&n| n as u64 > max_storage)
        || rows.div_ceil(64) as u64 > u64::from(limits.max_compute_workgroups_per_dimension)
    {
        return Err("Q8_0 matrix exceeds GPU buffer or dispatch limits".to_string());
    }

    // Pack the bytes into u32 words and zero-pad the last word for WGSL access.
    let mut words = vec![0u32; layout.padded_bytes / 4];
    for (i, &byte) in data[..layout.data_bytes].iter().enumerate() {
        words[i / 4] |= u32::from(byte) << ((i % 4) * 8);
    }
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
        contents: bytemuck::cast_slice(&words),
        usage: wgpu::BufferUsages::STORAGE,
    });
    let input = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("q8-input"),
        contents: bytemuck::cast_slice(x),
        usage: wgpu::BufferUsages::STORAGE,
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
    let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("q8-matvec"),
        source: wgpu::ShaderSource::Wgsl(SHADER.into()),
    });
    let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("q8-matvec-pipeline"),
        layout: None,
        module: &shader,
        entry_point: "main",
        compilation_options: Default::default(),
    });
    let group = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("q8-matvec-bindings"),
        layout: &pipeline.get_bind_group_layout(0),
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
    let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
        label: Some("q8-matvec-encoder"),
    });
    {
        let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
            label: Some("q8-matvec-pass"),
            timestamp_writes: None,
        });
        pass.set_pipeline(&pipeline);
        pass.set_bind_group(0, &group, &[]);
        pass.dispatch_workgroups(layout.rows.div_ceil(64), 1, 1);
    }
    encoder.copy_buffer_to_buffer(&output, 0, &staging, 0, layout.output_bytes as u64);
    queue.submit(Some(encoder.finish()));
    let slice = staging.slice(..);
    let (sender, receiver) = std::sync::mpsc::channel();
    slice.map_async(wgpu::MapMode::Read, move |result| {
        let _ = sender.send(result);
    });
    device.poll(wgpu::Maintain::Wait);
    receiver
        .recv()
        .map_err(|e| format!("Q8_0 readback channel failed: {e}"))?
        .map_err(|e| format!("Q8_0 readback failed: {e}"))?;
    let mapped = slice.get_mapped_range();
    let values = bytemuck::try_cast_slice::<u8, f32>(&mapped)
        .map_err(|e| format!("Q8_0 readback alignment: {e}"))?
        .to_vec();
    drop(mapped);
    staging.unmap();
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::validate_layout;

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
