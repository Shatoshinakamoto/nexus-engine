// =============================================================================
// File: crates/nexus-runtime/src/sharding.rs
// Purpose: Bounded row-shard plans for a single v1 model tensor.
// Security: Validates untrusted dimensions and byte lengths, limits plan size,
//           and checks arithmetic (CWE-20, CWE-125, CWE-190, CWE-400).
// =============================================================================

//! Experimental tensor row partitioning and score selection. These primitives
//! are NOT a trained router, whole-model scheduling, or memory-residency control.

/// Hard limit on plan entries to bound memory and JSON output.
pub const MAX_TENSOR_SHARDS: usize = 4096;

/// Physical v1 matrix layout. Quantized rows must be independently decodable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowEncoding {
    /// IEEE float32.
    F32,
    /// IEEE float16.
    F16,
    /// GGML Q8_0, 32 elements per 34-byte block.
    Q8,
    /// GGML Q4_0, 32 elements per 18-byte block.
    Q4,
    /// NFL-2: fixed-size blocks of `block_elems` weights in `block_bytes` bytes (Q4_K 256/144, Q6_K 256/210,
    /// BF16 as 8/16 so a row stays whole lanes for its kernel).
    Blocks {
        block_elems: usize,
        block_bytes: usize,
    },
    /// Row-aligned 2-bit codes preceded by row-major little-endian F32 scales.
    Ternary {
        group_size: usize,
        scales_bytes: usize,
    },
}

/// End-exclusive tensor-relative byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// Inclusive offset from the tensor's first byte.
    pub start: usize,
    /// Exclusive offset from the tensor's first byte.
    pub end: usize,
}

/// One consecutive row shard. Every row is represented exactly once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowShard {
    /// Zero-based shard number.
    pub index: usize,
    /// Zero-based scheduling batch; this is not evidence of concurrency.
    pub batch: usize,
    /// Inclusive row index.
    pub row_start: usize,
    /// Exclusive row index.
    pub row_end: usize,
    /// Data bytes, or ternary packed codes.
    pub data: ByteRange,
    /// Ternary scale bytes, if required.
    pub scales: Option<ByteRange>,
}

/// Divide one matrix into exactly `shards` contiguous nonempty row shards.
/// `max_active` limits the number of descriptors in a planned batch; an
/// executor must enforce actual residency separately. All offsets are relative
/// to the start of the tensor, not to the file or payload.
///
/// # Security
/// Rejects zero dimensions, invalid counts, malformed lengths and overflowing
/// arithmetic before returning a bounded plan (CWE-20/125/190/400).
pub fn plan_row_shards(
    rows: usize,
    cols: usize,
    encoding: RowEncoding,
    tensor_bytes: usize,
    shards: usize,
    max_active: usize,
) -> Result<Vec<RowShard>, &'static str> {
    if rows == 0 || cols == 0 {
        return Err("matrix dimensions must be nonzero");
    }
    if shards == 0 || shards > MAX_TENSOR_SHARDS || shards > rows {
        return Err("shards must be between 1 and min(rows, 4096)");
    }
    if max_active == 0 || max_active > shards {
        return Err("max_active must be between 1 and shards");
    }
    let mul = |a: usize, b: usize| a.checked_mul(b).ok_or("layout size overflow");
    let (data_offset, data_stride, scale_stride) = match encoding {
        RowEncoding::F32 => (0, mul(cols, 4)?, 0),
        RowEncoding::F16 => (0, mul(cols, 2)?, 0),
        RowEncoding::Q8 | RowEncoding::Q4 => {
            if cols & 31 != 0 {
                return Err("Q8/Q4 columns must be a multiple of 32");
            }
            let block_size = if encoding == RowEncoding::Q8 { 34 } else { 18 };
            (0, mul(cols / 32, block_size)?, 0)
        }
        RowEncoding::Blocks {
            block_elems,
            block_bytes,
        } => {
            // SECURITY: a zero block size would divide by zero; columns must tile whole blocks (CWE-369, CWE-20).
            if block_elems == 0 || block_bytes == 0 || !cols.is_multiple_of(block_elems) {
                return Err("block columns must be a nonzero multiple of the block size");
            }
            (0, mul(cols / block_elems, block_bytes)?, 0)
        }
        RowEncoding::Ternary {
            group_size,
            scales_bytes,
        } => {
            if group_size == 0 {
                return Err("ternary group size must be nonzero");
            }
            // Integer div_ceil is available since Rust 1.73 and avoids
            // overflow from computing (cols + group_size - 1).
            let groups = cols.div_ceil(group_size);
            let stride = mul(groups, 4)?;
            if scales_bytes != mul(rows, stride)? {
                return Err("ternary scale byte length mismatch");
            }
            (scales_bytes, cols.div_ceil(4), stride)
        }
    };
    let expected = data_offset
        .checked_add(mul(rows, data_stride)?)
        .ok_or("layout size overflow")?;
    if tensor_bytes != expected {
        return Err("tensor byte length mismatch");
    }
    let mut result = Vec::with_capacity(shards);
    let mut start = 0;
    for index in 0..shards {
        let end = start + rows / shards + usize::from(index < rows % shards);
        let data = ByteRange {
            start: data_offset + start * data_stride,
            end: data_offset + end * data_stride,
        };
        let scales = if scale_stride == 0 {
            None
        } else {
            Some(ByteRange {
                start: start * scale_stride,
                end: end * scale_stride,
            })
        };
        result.push(RowShard {
            index,
            batch: index / max_active,
            row_start: start,
            row_end: end,
            data,
            scales,
        });
        start = end;
    }
    Ok(result)
}

/// Select the `k` highest caller-provided shard scores; ties favor lower indices.
///
/// These scores must come from an independently validated router. Sorting scores
/// is not itself learning, proof of quality, or whole-model routing. Rejects
/// non-finite scores, empty input and out-of-range budgets (CWE-20/400).
pub fn select_top_k_shards(scores: &[f32], k: usize) -> Result<Vec<usize>, &'static str> {
    if scores.is_empty() || scores.len() > MAX_TENSOR_SHARDS || k == 0 || k > scores.len() {
        return Err("score count and k must be between 1 and 4096 with k <= scores");
    }
    if scores.iter().any(|s| !s.is_finite()) {
        return Err("shard scores must be finite");
    }
    let mut indices: Vec<usize> = (0..scores.len()).collect();
    indices.sort_unstable_by(|&a, &b| {
        // The finite-value check makes partial_cmp total here, including signed zero.
        scores[b]
            .partial_cmp(&scores[a])
            .unwrap()
            .then_with(|| a.cmp(&b))
    });
    indices.truncate(k);
    Ok(indices)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_scores_deterministically_and_reject_invalid_input() {
        assert_eq!(
            select_top_k_shards(&[1.0, 3.0, 3.0, -1.0], 2).unwrap(),
            vec![1, 2]
        );
        assert_eq!(select_top_k_shards(&[-0.0, 0.0], 2).unwrap(), vec![0, 1]);
        assert!(select_top_k_shards(&[], 1).is_err());
        assert!(select_top_k_shards(&[1.0], 0).is_err());
        assert!(select_top_k_shards(&[1.0], 2).is_err());
        assert!(select_top_k_shards(&[f32::NAN], 1).is_err());
        assert!(select_top_k_shards(&[f32::INFINITY], 1).is_err());
        assert!(select_top_k_shards(&vec![0.0; MAX_TENSOR_SHARDS + 1], 1).is_err());
    }

    #[test]
    fn balanced_exact_rows_and_batches() {
        let p = plan_row_shards(11, 4, RowEncoding::F32, 176, 4, 2).unwrap();
        assert_eq!(
            p.iter()
                .map(|s| (s.row_start, s.row_end, s.batch))
                .collect::<Vec<_>>(),
            vec![(0, 3, 0), (3, 6, 0), (6, 9, 1), (9, 11, 1)]
        );
        assert_eq!(p[0].data, ByteRange { start: 0, end: 48 });
        assert_eq!(
            p[3].data,
            ByteRange {
                start: 144,
                end: 176
            }
        );
    }

    #[test]
    fn ternary_scale_and_code_ranges_are_row_aligned() {
        let p = plan_row_shards(
            5,
            7,
            RowEncoding::Ternary {
                group_size: 3,
                scales_bytes: 60,
            },
            70,
            3,
            1,
        )
        .unwrap();
        assert_eq!(p[1].scales, Some(ByteRange { start: 24, end: 48 }));
        assert_eq!(p[1].data, ByteRange { start: 64, end: 68 });
        assert_eq!(p[2].data.end, 70);
    }

    #[test]
    fn ternary_ceil_handles_large_dimensions_without_overflow() {
        // This plans ranges only; it does not allocate a tensor of this size.
        let packed_bytes = usize::MAX / 4 + 1;
        let plan = plan_row_shards(
            1,
            usize::MAX,
            RowEncoding::Ternary {
                group_size: usize::MAX,
                scales_bytes: 4,
            },
            packed_bytes + 4,
            1,
            1,
        )
        .unwrap();
        assert_eq!(plan[0].scales, Some(ByteRange { start: 0, end: 4 }));
        assert_eq!(plan[0].data.end, packed_bytes + 4);
        assert!(plan_row_shards(
            1,
            usize::MAX,
            RowEncoding::Ternary {
                group_size: 1,
                scales_bytes: 4,
            },
            0,
            1,
            1,
        )
        .is_err());
    }

    #[test]
    fn q_formats_and_rejection() {
        assert_eq!(
            plan_row_shards(2, 32, RowEncoding::Q8, 68, 2, 1).unwrap()[1]
                .data
                .start,
            34
        );
        assert_eq!(
            plan_row_shards(2, 32, RowEncoding::Q4, 36, 2, 1).unwrap()[1]
                .data
                .start,
            18
        );
        assert!(plan_row_shards(1, 33, RowEncoding::Q8, 68, 1, 1).is_err());
        assert!(plan_row_shards(
            5,
            7,
            RowEncoding::Ternary {
                group_size: 3,
                scales_bytes: 59
            },
            69,
            1,
            1
        )
        .is_err());
        assert!(plan_row_shards(
            5,
            7,
            RowEncoding::Ternary {
                group_size: 0,
                scales_bytes: 0
            },
            0,
            1,
            1
        )
        .is_err());
        assert!(plan_row_shards(5, 7, RowEncoding::F16, 69, 1, 1).is_err());
        for (rows, cols, shards, active) in [
            (0, 1, 1, 1),
            (1, 0, 1, 1),
            (1, 1, 0, 1),
            (2, 1, 3, 1),
            (2, 1, 2, 0),
            (2, 1, 2, 3),
            (5000, 1, 4097, 1),
        ] {
            assert!(plan_row_shards(rows, cols, RowEncoding::F16, 0, shards, active).is_err());
        }
        assert!(plan_row_shards(usize::MAX, 2, RowEncoding::F32, 0, 1, 1).is_err());
        assert!(plan_row_shards(1, usize::MAX, RowEncoding::F32, 0, 1, 1).is_err());
    }

    #[test]
    fn exhaustive_small_partitions_cover_rows_and_bytes_once() {
        for rows in 1..64 {
            for shards in 1..=rows {
                for active in 1..=shards {
                    let plan =
                        plan_row_shards(rows, 5, RowEncoding::F16, rows * 10, shards, active)
                            .unwrap();
                    let mut end = 0;
                    for (i, s) in plan.iter().enumerate() {
                        assert_eq!(s.row_start, end);
                        assert!(s.row_end > s.row_start);
                        assert_eq!(s.data.start, s.row_start * 10);
                        assert_eq!(s.data.end, s.row_end * 10);
                        assert_eq!(s.batch, i / active);
                        end = s.row_end;
                    }
                    assert_eq!(end, rows);
                }
            }
        }
    }
}
