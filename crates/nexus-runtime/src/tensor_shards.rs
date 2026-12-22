// =============================================================================
// File: crates/nexus-runtime/src/tensor_shards.rs
// Purpose: Experimental v1 row-sharded single-tensor CPU matvec.
// Security: Validate tensor shapes, offsets, encoding and lengths before reads;
//           cap number of shards (CWE-20, CWE-125, CWE-190, CWE-400).
// =============================================================================

//! Single-tensor experiment, not integrated into autoregressive inference.
//! The OS may retain mapped pages; this does not enforce a resident memory cap.

use crate::error::{Result, RuntimeError};
use crate::shard_buffer::ShardBuffer;
use crate::sharding::{plan_row_shards, RowEncoding, RowShard};
use nexus_ollama::{NexusFile, NexusTensorDtype, NexusTensorEntry};
use nexus_ternary_kernels::{
    matmul_packed_bytes, matvec_f16, matvec_f32, matvec_q4_0, matvec_q8_0,
};

/// Options for sequential temporary weight-buffered shard execution.
#[derive(Debug, Clone, Copy)]
pub struct BufferedShardOptions {
    /// Exact number of logical row shards.
    pub shards: usize,
    /// Maximum descriptors per planning batch; execution is still sequential.
    pub max_active: usize,
    /// Limit for initialized encoded bytes of one owned shard buffer.
    pub max_encoded_bytes: usize,
    /// Best-effort volatile clearing of owned encoded bytes before release.
    pub scrub_on_drop: bool,
}

/// Accounting for one selected-row matrix operation, not a whole-model metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutedMatvecStats {
    /// Selected row shards whose matrix kernels completed.
    pub executed_shards: usize,
    /// Row shards not passed to matrix kernels.
    pub skipped_shards: usize,
    /// Logical weight elements evaluated in selected rows of this tensor.
    pub active_weight_elements: usize,
    /// Logical weight elements in the complete tensor.
    pub total_weight_elements: usize,
    /// Sum of selected encoded data/scale range lengths, not measured disk I/O.
    pub selected_encoded_bytes: usize,
    /// Maximum initialized bytes in the owned shard buffer; zero for mapped execution.
    pub peak_owned_encoded_bytes: usize,
    /// Whether clearing the owned shard buffer before release was enabled.
    pub buffer_scrubbing_enabled: bool,
}

/// Validate a v1 matrix tensor and compute its bounded, tensor-relative row plan.
pub fn plan_tensor_shards(
    entry: &NexusTensorEntry,
    shards: usize,
    max_active: usize,
) -> Result<Vec<RowShard>> {
    if entry.shape.len() != 2 {
        return Err(RuntimeError::Format(
            "row-shard planning requires a two-dimensional tensor".into(),
        ));
    }
    let size = usize::try_from(entry.byte_len)
        .map_err(|_| RuntimeError::Format("tensor length exceeds addressable memory".into()))?;
    let encoding = match entry.dtype {
        NexusTensorDtype::F32 => RowEncoding::F32,
        NexusTensorDtype::F16 => RowEncoding::F16,
        NexusTensorDtype::Q8_0 => RowEncoding::Q8,
        NexusTensorDtype::Q4_0 => RowEncoding::Q4,
        // NFL-2 (opt-in) in-place K-quant / BF16 tensors.
        NexusTensorDtype::Q4_K => RowEncoding::Blocks {
            block_elems: 256,
            block_bytes: 144,
        },
        NexusTensorDtype::Q5_K => RowEncoding::Blocks {
            block_elems: 256,
            block_bytes: 176,
        },
        NexusTensorDtype::Q6_K => RowEncoding::Blocks {
            block_elems: 256,
            block_bytes: 210,
        },
        NexusTensorDtype::BF16 => RowEncoding::Blocks {
            block_elems: 8,
            block_bytes: 16,
        },
        // BML-1 (opt-in) in-place low-bit blocks.
        NexusTensorDtype::LowBit(k) => RowEncoding::Blocks {
            block_elems: k.block_elems(),
            block_bytes: k.block_bytes(),
        },
        NexusTensorDtype::Ternary2BitGrouped => RowEncoding::Ternary {
            group_size: entry.group_size.unwrap_or(0),
            scales_bytes: usize::try_from(entry.scales_byte_len.unwrap_or(0)).map_err(|_| {
                RuntimeError::Format("scale length exceeds addressable memory".into())
            })?,
        },
    };
    plan_row_shards(
        entry.shape[0],
        entry.shape[1],
        encoding,
        size,
        shards,
        max_active,
    )
    .map_err(|e| RuntimeError::Format(format!("tensor '{}': {e}", entry.name)))
}

// Caller validates that the F32 byte length is divisible by four. Decoding is
// also used when a mapped/owned slice is not aligned for a zero-copy cast.
fn decode_f32_le(data: &[u8]) -> Vec<f32> {
    debug_assert_eq!(data.len() & 3, 0);
    data.chunks(4)
        .map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect()
}

/// Compute one complete v1 tensor matvec, processing row shards sequentially.
///
/// Every row is computed: this is paging-oriented partitioning, not sparsity.
/// `max_active` sets batch labels in the plan but this prototype uses at most
/// one shard at a time even when a larger batch is allowed. It does not evict
/// mapped pages or enforce process memory limits, and is not used by `run`.
///
/// # Security
/// Validates all shapes and ranges before slice indexing (CWE-125/190/400).
pub fn matvec_tensor_sharded(
    file: &NexusFile,
    name: &str,
    x: &[f32],
    out: &mut [f32],
    shards: usize,
    max_active: usize,
) -> Result<()> {
    let selected: Vec<usize> = (0..shards.min(crate::sharding::MAX_TENSOR_SHARDS)).collect();
    matvec_tensor_routed_shards(file, name, x, out, shards, max_active, &selected)?;
    Ok(())
}

/// Compute ONLY explicitly selected row shards; all other output rows become zero.
///
/// This is an experimental masked matrix primitive, **not** an equivalent dense
/// model, a trained router, or a full-model active parameter count. The caller
/// must supply a validated per-token routing decision and compatible downstream
/// graph. Arbitrarily dropping rows can damage output quality. Mapped pages and
/// OS readahead are not controlled, and no physical I/O or RAM bound is claimed.
/// Selection count is distinct from the maximum simultaneous working-set count;
/// this prototype processes selected shards sequentially (at most one at once).
///
/// Rejects empty, duplicate or out-of-range shard IDs before modifying `out`.
/// On kernel errors after execution starts `out` may be partially modified.
/// Returns accounting only after all selected kernels complete.
///
/// # Security
/// Validates shape, layout, selection and byte bounds (CWE-20/125/190/400).
pub fn matvec_tensor_routed_shards(
    file: &NexusFile,
    name: &str,
    x: &[f32],
    out: &mut [f32],
    shards: usize,
    max_active: usize,
    selected: &[usize],
) -> Result<RoutedMatvecStats> {
    routed_impl(
        file,
        name,
        x,
        out,
        selected,
        BufferedShardOptions {
            shards,
            max_active,
            max_encoded_bytes: 0,
            scrub_on_drop: false,
        },
        false,
    )
}

/// Execute selected shards with one temporary owned encoded buffer at a time.
///
/// Rejects a shard that exceeds `max_encoded_bytes` before modifying `out`.
/// Every owned shard buffer is dropped before the next is allocated; optional
/// volatile clearing covers that owned copy only, including error/unwind paths.
/// This is still an experimental single-matrix API, not model inference. It
/// does not cap RSS, mapped file pages, allocator capacity, kernel scratch,
/// model state or parallel calls. `max_active` does not create concurrency.
///
/// # Security
/// Uses fallible bounded allocation and validates selection and ranges
/// (CWE-20/125/190/400); clearing does not erase copies or OS cache (CWE-226).
pub fn matvec_tensor_routed_buffered(
    file: &NexusFile,
    name: &str,
    x: &[f32],
    out: &mut [f32],
    options: BufferedShardOptions,
    selected: &[usize],
) -> Result<RoutedMatvecStats> {
    routed_impl(file, name, x, out, selected, options, true)
}

fn routed_impl(
    file: &NexusFile,
    name: &str,
    x: &[f32],
    out: &mut [f32],
    selected: &[usize],
    options: BufferedShardOptions,
    buffered: bool,
) -> Result<RoutedMatvecStats> {
    let shards = options.shards;
    let max_active = options.max_active;
    let entry = file
        .tensor_entry(name)
        .ok_or_else(|| RuntimeError::Format(format!("tensor '{name}' not found")))?;
    let plan = plan_tensor_shards(entry, shards, max_active)?;
    let (rows, cols) = (entry.shape[0], entry.shape[1]);
    if x.len() != cols || out.len() != rows {
        return Err(RuntimeError::Format(format!(
            "matvec shape mismatch for '{name}'"
        )));
    }
    if selected.is_empty() || selected.len() > shards {
        return Err(RuntimeError::InvalidInput(
            "invalid selected shard count".into(),
        ));
    }
    let mut mask = vec![false; shards];
    for &id in selected {
        if id >= shards || mask[id] {
            return Err(RuntimeError::InvalidInput(
                "duplicate or out-of-range shard ID".into(),
            ));
        }
        mask[id] = true;
    }
    let total_weight_elements = rows
        .checked_mul(cols)
        .ok_or_else(|| RuntimeError::Format("tensor element count overflow".into()))?;
    if buffered {
        for shard in plan.iter().filter(|s| mask[s.index]) {
            let len = (shard.data.end - shard.data.start)
                .checked_add(shard.scales.map_or(0, |r| r.end - r.start))
                .ok_or_else(|| RuntimeError::Format("shard byte length overflow".into()))?;
            if len > options.max_encoded_bytes {
                return Err(RuntimeError::InvalidInput(format!(
                    "shard {} requires {len} encoded bytes, exceeding budget {}",
                    shard.index, options.max_encoded_bytes
                )));
            }
        }
    }
    let mut stats = RoutedMatvecStats {
        executed_shards: 0,
        skipped_shards: shards - selected.len(),
        active_weight_elements: 0,
        total_weight_elements,
        selected_encoded_bytes: 0,
        peak_owned_encoded_bytes: 0,
        buffer_scrubbing_enabled: buffered && options.scrub_on_drop,
    };
    // Validate and obtain the mapping before touching the output; inactive shard
    // data and scale slices are never handed to a kernel.
    let raw = file.tensor_bytes(entry)?;
    out.fill(0.0);
    for shard in plan {
        if !mask[shard.index] {
            continue;
        }
        let count = shard.row_end - shard.row_start;
        stats.active_weight_elements += count * cols;
        stats.selected_encoded_bytes += shard.data.end - shard.data.start;
        if let Some(scales) = shard.scales {
            stats.selected_encoded_bytes += scales.end - scales.start;
        }
        stats.executed_shards += 1;
        let mapped_data = &raw[shard.data.start..shard.data.end];
        let mapped_scales = shard.scales.map_or(&[][..], |r| &raw[r.start..r.end]);
        // The owned buffer is scoped to this iteration and is dropped on normal
        // completion, `continue`, kernel error or unwind before the next shard.
        let owned = if buffered {
            let buffer = ShardBuffer::new(
                mapped_data,
                mapped_scales,
                options.max_encoded_bytes,
                options.scrub_on_drop,
            )
            .map_err(|message| RuntimeError::InvalidInput(message.into()))?;
            stats.peak_owned_encoded_bytes =
                stats.peak_owned_encoded_bytes.max(buffer.encoded_len());
            Some(buffer)
        } else {
            None
        };
        let (data, scales) = owned
            .as_ref()
            .map_or((mapped_data, mapped_scales), ShardBuffer::parts);
        let output = &mut out[shard.row_start..shard.row_end];
        match entry.dtype {
            NexusTensorDtype::F32 => {
                #[cfg(target_endian = "little")]
                if let Ok(weights) = bytemuck::try_cast_slice::<u8, f32>(data) {
                    matvec_f32(count, cols, weights, x, output)?;
                    continue;
                }
                // The validated F32 row plan guarantees the slice length is a
                // multiple of four, so no partial final chunk can occur.
                let weights = decode_f32_le(data);
                matvec_f32(count, cols, &weights, x, output)?;
            }
            NexusTensorDtype::F16 => matvec_f16(count, cols, data, x, output)?,
            NexusTensorDtype::Q8_0 => matvec_q8_0(count, cols, data, x, output)?,
            NexusTensorDtype::Q4_0 => matvec_q4_0(count, cols, data, x, output)?,
            NexusTensorDtype::Q4_K => {
                nexus_ternary_kernels::kquant::matvec_q4_k(count, cols, data, x, output)?
            }
            NexusTensorDtype::Q5_K => {
                nexus_ternary_kernels::kquant::matvec_q5_k(count, cols, data, x, output)?
            }
            NexusTensorDtype::Q6_K => {
                nexus_ternary_kernels::kquant::matvec_q6_k(count, cols, data, x, output)?
            }
            NexusTensorDtype::BF16 => {
                nexus_ternary_kernels::kquant::matvec_bf16(count, cols, data, x, output)?
            }
            NexusTensorDtype::LowBit(k) => {
                crate::lowbit::matvec_lowbit(k, count, cols, data, x, output)?
            }
            NexusTensorDtype::Ternary2BitGrouped => {
                if shard.scales.is_none() {
                    return Err(RuntimeError::Format("missing ternary scales".into()));
                }
                matmul_packed_bytes(
                    count,
                    cols,
                    entry.group_size.unwrap_or(0),
                    scales,
                    data,
                    x,
                    output,
                )?;
            }
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::decode_f32_le;

    #[test]
    fn f32_fallback_decodes_little_endian_rows_at_nonzero_offset() {
        let expected = [1.0f32, -2.5, 0.25];
        let mut bytes = vec![0xff];
        for value in expected {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        assert_eq!(decode_f32_le(&bytes[1..]), expected);
    }
}
