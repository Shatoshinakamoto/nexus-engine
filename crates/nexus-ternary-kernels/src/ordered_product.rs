// =============================================================================
// @security NIST SP 800-218 PW.4, CWE-125, CWE-787, CWE-190, CWE-400.
// File: crates/nexus-ternary-kernels/src/ordered_product.rs
// Purpose: BML-14 (docs/research/tpu-big-model-lessons.md). Products of f32 matrices whose sums run in index order, and
//          a transposed copy. Latent attention (DeepSeek-V2 and later, Kimi K2; `latent_attention.rs` in
//          nexus-runtime) needs four such products per layer: query times key weights, cached rows times queries,
//          attention weights times cached rows, and the result times value weights.
//          Its first version made every one of these numbers with `a.iter().zip(b).map(|(x, y)| x * y).sum()`. The
//          order of the additions is part of the result, so the compiler must do them one after the other: about four
//          cycles for each. The same additions in the same order run eight at a time when the registers hold eight
//          DIFFERENT sums (eight columns of the result) instead of eight parts of one sum. Up to twelve registers are
//          worked on together, so no addition waits for the one before it.
// Exact bits: `c[m][j]` is `((c + a[0] b[0][j]) + a[1] b[1][j]) + ...` with one multiplication and one addition per
//          step (no fused multiply-add), as in the scalar loop. The result does not depend on the tile sizes, on the
//          number of rows or columns worked on together, or on the processor (tested against the scalar loop).
// Inputs:  f32 slices from the caller (activations, decoded weights). Outputs: added to the caller's slice.
// Trust boundaries: none crossed; lengths come from model shapes, so every one is checked here.
// Security controls:
//   - CWE-125 / CWE-787 / CWE-190: `add_product` and `turn` check all lengths with overflow-checked arithmetic before
//     the unsafe bodies start; those bodies form addresses only from the checked sizes.
//   - NIST SP 800-218 PW.4: intrinsics only behind the run-time check for AVX2; every other processor runs the
//     portable loop, which gives the same bits.
//   - No allocation (CWE-400).
// Dependencies: `std::arch` only.
// Remove: this file, its line in lib.rs, and `latent_attention.rs` in nexus-runtime, which is its only user.
// =============================================================================

use crate::TernaryError;

/// Floats per register.
const LANES: usize = 8;

/// An error for lengths that do not fit together. Sizes only, no data (CWE-209).
fn shape_error(what: &str) -> TernaryError {
    TernaryError::CorruptData(format!("ordered product: {what}"))
}

/// The number of floats that `rows` rows of `width` take when they start `stride` apart.
fn extent(rows: usize, stride: usize, width: usize) -> Option<usize> {
    match rows {
        0 => Some(0),
        _ => (rows - 1).checked_mul(stride)?.checked_add(width),
    }
}

/// Adds the matrix product `a * b` to `c`: `c[m][j] += a[m][0] * b[0][j] + a[m][1] * b[1][j] + ...`, where every sum
/// starts with the old `c[m][j]` and runs in the order written here.
///
/// To get exactly what `x.iter().zip(y).map(|(x, y)| x * y).sum::<f32>()` returns, start `c` at `-0.0`: that is what
/// the standard library starts from, and the only value that never changes the first addition.
///
/// # Parameters
/// - `a`: the rows of the left matrix, all of the same length (the depth of the product).
/// - `b`, `b_stride`: the right matrix; row `k` is `b[k * b_stride..][..width]`.
/// - `width`: columns of the result.
/// - `c`, `c_stride`: the result; row `m` is `c[m * c_stride..][..width]`. Floats between the rows are not touched.
///
/// # Errors
/// Rows of `a` with different lengths, or a `b` or `c` that is too short. Nothing is written then. An empty product
/// (no rows, no columns or no depth) is fine and changes nothing.
///
/// # Security
/// All sizes are overflow-checked against the slice lengths before any unsafe access (CWE-125, CWE-190, CWE-787).
pub fn add_product(
    a: &[&[f32]],
    b: &[f32],
    b_stride: usize,
    width: usize,
    c: &mut [f32],
    c_stride: usize,
) -> Result<(), TernaryError> {
    let Some(depth) = a.first().map(|r| r.len()) else {
        return Ok(());
    };
    if a.iter().any(|r| r.len() != depth) {
        return Err(shape_error("left rows of different lengths"));
    }
    if width > c_stride && a.len() > 1 {
        return Err(shape_error("result rows overlap"));
    }
    if extent(depth, b_stride, width).is_none_or(|n| n > b.len()) {
        return Err(shape_error("right matrix too short"));
    }
    if extent(a.len(), c_stride, width).is_none_or(|n| n > c.len()) {
        return Err(shape_error("result too short"));
    }
    if width == 0 || depth == 0 {
        return Ok(());
    }
    let whole = width / LANES * LANES;
    #[cfg(target_arch = "x86_64")]
    if crate::simd::has_avx2() {
        // SAFETY: AVX2 was just checked; every row of `a` holds `depth` floats, `b` holds `depth` rows and `c` holds
        // `a.len()` rows of `width >= whole` floats at their strides (checked above).
        unsafe { avx2::add_product(a, depth, b, b_stride, whole, c, c_stride) };
        tail(a, b, b_stride, whole..width, c, c_stride);
        return Ok(());
    }
    portable(a, b, b_stride, whole, c, c_stride);
    tail(a, b, b_stride, whole..width, c, c_stride);
    Ok(())
}

/// The columns that do not fill a register, one at a time.
fn tail(
    a: &[&[f32]],
    b: &[f32],
    b_stride: usize,
    columns: std::ops::Range<usize>,
    c: &mut [f32],
    c_stride: usize,
) {
    for (m, row) in a.iter().enumerate() {
        for j in columns.clone() {
            let slot = &mut c[m * c_stride + j];
            for (k, x) in row.iter().enumerate() {
                *slot += x * b[k * b_stride + j];
            }
        }
    }
}

/// The whole registers of [`add_product`] without intrinsics: eight sums side by side, which the compiler can keep in
/// vector registers on any processor, because each sum keeps its own order.
fn portable(
    a: &[&[f32]],
    b: &[f32],
    b_stride: usize,
    whole: usize,
    c: &mut [f32],
    c_stride: usize,
) {
    for (m, row) in a.iter().enumerate() {
        let columns = c[m * c_stride..][..whole].as_chunks_mut::<LANES>().0;
        for (block, out) in columns.iter_mut().enumerate() {
            let mut sums = *out;
            for (k, x) in row.iter().enumerate() {
                let weights = &b[k * b_stride + block * LANES..][..LANES];
                for (s, w) in sums.iter_mut().zip(weights) {
                    *s += x * w;
                }
            }
            *out = sums;
        }
    }
}

/// Transposed copy: `dst[j * dst_stride + i] = src[i * src_stride + j]` for `rows` rows `i` and `cols` columns `j`.
///
/// # Errors
/// Slices that are too short for these sizes, or a `dst_stride` smaller than `rows` (the copies would overlap).
///
/// # Security
/// Overflow-checked sizes before any unsafe access (CWE-125, CWE-190, CWE-787).
pub fn turn(
    src: &[f32],
    src_stride: usize,
    rows: usize,
    cols: usize,
    dst: &mut [f32],
    dst_stride: usize,
) -> Result<(), TernaryError> {
    if rows == 0 || cols == 0 {
        return Ok(());
    }
    if rows > dst_stride && cols > 1 {
        return Err(shape_error("turned rows overlap"));
    }
    if extent(rows, src_stride, cols).is_none_or(|n| n > src.len())
        || extent(cols, dst_stride, rows).is_none_or(|n| n > dst.len())
    {
        return Err(shape_error("matrix to turn too short"));
    }
    let (mut whole_rows, mut whole_cols) = (0, 0);
    #[cfg(target_arch = "x86_64")]
    if crate::simd::has_avx2() {
        (whole_rows, whole_cols) = (rows / LANES * LANES, cols / LANES * LANES);
        for i in (0..whole_rows).step_by(LANES) {
            for j in (0..whole_cols).step_by(LANES) {
                // SAFETY: AVX2 was just checked. The 8 x 8 square at row `i`, column `j` lies inside the `rows` x
                // `cols` source, and its turned copy inside the target (both checked above).
                unsafe {
                    avx2::turn8(
                        src.as_ptr().add(i * src_stride + j),
                        src_stride,
                        dst.as_mut_ptr().add(j * dst_stride + i),
                        dst_stride,
                    )
                };
            }
        }
    }
    // What the squares left over: columns to the right of them, then the rows below.
    for i in 0..rows {
        let from = if i < whole_rows { whole_cols } else { 0 };
        for j in from..cols {
            dst[j * dst_stride + i] = src[i * src_stride + j];
        }
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    //! AVX2 bodies. Every function needs AVX2 and the sizes its caller checked.

    use super::LANES;
    use std::arch::x86_64::*;

    /// One tile of the product: `M` rows and `V` registers of eight columns, over the whole depth.
    ///
    /// # Safety
    /// AVX2 must be available. Every pointer of `a` must have `depth` readable floats, `b + k * b_stride` must have
    /// `8 V` readable floats for every `k < depth`, and `c + m * c_stride` `8 V` writable ones for every `m < M`.
    #[target_feature(enable = "avx2")]
    unsafe fn tile<const M: usize, const V: usize>(
        a: &[*const f32; M],
        depth: usize,
        b: *const f32,
        b_stride: usize,
        c: *mut f32,
        c_stride: usize,
    ) {
        let mut sums: [[__m256; V]; M] = std::array::from_fn(|m| {
            std::array::from_fn(|v| _mm256_loadu_ps(c.add(m * c_stride + v * LANES)))
        });
        for k in 0..depth {
            let row = b.add(k * b_stride);
            let w: [__m256; V] = std::array::from_fn(|v| _mm256_loadu_ps(row.add(v * LANES)));
            for (x, line) in a.iter().zip(&mut sums) {
                let x = _mm256_broadcast_ss(&*x.add(k));
                for (s, w) in line.iter_mut().zip(&w) {
                    // Multiply, then add: two roundings, as in the scalar loop (no fused multiply-add).
                    *s = _mm256_add_ps(*s, _mm256_mul_ps(x, *w));
                }
            }
        }
        for (m, line) in sums.iter().enumerate() {
            for (v, s) in line.iter().enumerate() {
                _mm256_storeu_ps(c.add(m * c_stride + v * LANES), *s);
            }
        }
    }

    /// All columns of `M` rows, in tiles of at most `WIDE` registers.
    ///
    /// # Safety
    /// As [`tile`], for `whole` columns instead of `8 V`; `whole` must be a multiple of 8.
    #[target_feature(enable = "avx2")]
    unsafe fn rows<const M: usize, const WIDE: usize>(
        a: &[&[f32]],
        depth: usize,
        b: *const f32,
        b_stride: usize,
        whole: usize,
        c: *mut f32,
        c_stride: usize,
    ) {
        debug_assert!(a.len() == M && a.iter().all(|r| r.len() == depth));
        let a: [*const f32; M] = std::array::from_fn(|m| a[m].as_ptr());
        let mut j = 0;
        while j < whole {
            let (b, c) = (b.add(j), c.add(j));
            let left = (whole - j) / LANES;
            let used = if left >= WIDE {
                tile::<M, WIDE>(&a, depth, b, b_stride, c, c_stride);
                WIDE
            } else if WIDE > 4 && left >= 4 {
                tile::<M, 4>(&a, depth, b, b_stride, c, c_stride);
                4
            } else if WIDE > 2 && left >= 2 {
                tile::<M, 2>(&a, depth, b, b_stride, c, c_stride);
                2
            } else {
                tile::<M, 1>(&a, depth, b, b_stride, c, c_stride);
                1
            };
            j += used * LANES;
        }
    }

    /// The first `whole` columns of [`super::add_product`].
    ///
    /// The tiles hold 8 to 12 sums in registers. Fewer would leave the processor waiting for its own additions, more
    /// would not fit beside the weights and the input.
    ///
    /// # Safety
    /// AVX2 must be available; every row of `a` must hold `depth` floats, `b` `depth` rows and `c` `a.len()` rows of
    /// at least `whole` floats at their strides; `whole` must be a multiple of 8.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn add_product(
        a: &[&[f32]],
        depth: usize,
        b: &[f32],
        b_stride: usize,
        whole: usize,
        c: &mut [f32],
        c_stride: usize,
    ) {
        let (b, c) = (b.as_ptr(), c.as_mut_ptr());
        let mut first = 0;
        while first < a.len() {
            let left = a.len() - first;
            // Seven to eleven rows are split evenly, so the last tile is never a single row.
            let here = match left {
                0..=6 => left,
                7..=11 => left.div_ceil(2),
                _ => 6,
            };
            let part = &a[first..first + here];
            let c = c.add(first * c_stride);
            match here {
                1 => rows::<1, 8>(part, depth, b, b_stride, whole, c, c_stride),
                2 => rows::<2, 4>(part, depth, b, b_stride, whole, c, c_stride),
                3 => rows::<3, 4>(part, depth, b, b_stride, whole, c, c_stride),
                4 => rows::<4, 2>(part, depth, b, b_stride, whole, c, c_stride),
                5 => rows::<5, 2>(part, depth, b, b_stride, whole, c, c_stride),
                _ => rows::<6, 2>(part, depth, b, b_stride, whole, c, c_stride),
            }
            first += here;
        }
    }

    /// Turns one square of 8 x 8 floats.
    ///
    /// # Safety
    /// AVX2 must be available; eight rows of eight floats must be readable at `src` (`src_stride` apart) and writable
    /// at `dst` (`dst_stride` apart).
    #[inline]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn turn8(
        src: *const f32,
        src_stride: usize,
        dst: *mut f32,
        dst_stride: usize,
    ) {
        for half in 0..2 {
            // Half a column block: rows 0 to 3 in the low lanes, rows 4 to 7 in the high lanes.
            let r: [__m256; 4] = std::array::from_fn(|i| {
                let low = _mm_loadu_ps(src.add(i * src_stride + 4 * half));
                let high = _mm_loadu_ps(src.add((i + 4) * src_stride + 4 * half));
                _mm256_insertf128_ps::<1>(_mm256_castps128_ps256(low), high)
            });
            let (a, b) = (
                _mm256_unpacklo_ps(r[0], r[1]),
                _mm256_unpackhi_ps(r[0], r[1]),
            );
            let (c, d) = (
                _mm256_unpacklo_ps(r[2], r[3]),
                _mm256_unpackhi_ps(r[2], r[3]),
            );
            let columns = [
                _mm256_shuffle_ps::<0x44>(a, c),
                _mm256_shuffle_ps::<0xEE>(a, c),
                _mm256_shuffle_ps::<0x44>(b, d),
                _mm256_shuffle_ps::<0xEE>(b, d),
            ];
            for (i, column) in columns.into_iter().enumerate() {
                _mm256_storeu_ps(dst.add((4 * half + i) * dst_stride), column);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic floats (xorshift) between -1 and 1, some of them zeros of either sign, very small or very large.
    fn numbers(n: usize, seed: u64) -> Vec<f32> {
        let mut s = seed | 1;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                let v = ((s >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0;
                match s % 61 {
                    0 => 0.0,
                    1 => -0.0,
                    2 => v * 1e-39,
                    3 => v * 1e30,
                    _ => v,
                }
            })
            .collect()
    }

    fn bits(v: &[f32]) -> Vec<u32> {
        v.iter().map(|x| x.to_bits()).collect()
    }

    #[test]
    fn every_size_gives_the_bits_of_the_scalar_sum() {
        for rows in 1..=14 {
            for (depth, width) in [(1, 8), (3, 1), (16, 16), (17, 30), (64, 72), (40, 7)] {
                let (b_stride, c_stride) = (width + 3, width + 2);
                let left = numbers(rows * depth, 11 + rows as u64);
                let a: Vec<&[f32]> = left.chunks(depth).collect();
                let b = numbers(depth * b_stride, 5 + width as u64);
                let gap = 7.25f32;
                let mut got = vec![gap; rows * c_stride];
                for row in got.chunks_mut(c_stride) {
                    row[..width].fill(-0.0);
                }
                let mut plain = got.clone();
                add_product(&a, &b, b_stride, width, &mut got, c_stride).unwrap();
                for m in 0..rows {
                    for j in 0..width {
                        let column: Vec<f32> = (0..depth).map(|k| b[k * b_stride + j]).collect();
                        // The very expression that latent attention used before.
                        let want: f32 = a[m].iter().zip(&column).map(|(x, y)| x * y).sum();
                        assert_eq!(got[m * c_stride + j].to_bits(), want.to_bits());
                    }
                    // SECURITY: floats between the rows stay as they were (CWE-787).
                    assert!(got[m * c_stride + width..][..2].iter().all(|v| *v == gap));
                }
                // The loop for processors without AVX2 gives the same bits.
                let whole = width / LANES * LANES;
                portable(&a, &b, b_stride, whole, &mut plain, c_stride);
                tail(&a, &b, b_stride, whole..width, &mut plain, c_stride);
                assert_eq!(bits(&got), bits(&plain));
            }
        }
    }

    #[test]
    fn a_product_in_parts_equals_the_whole() {
        let (rows, depth, width) = (5, 48, 40);
        let left = numbers(rows * depth, 3);
        let b = numbers(depth * width, 4);
        let start = numbers(rows * width, 9);
        let mut whole = start.clone();
        let a: Vec<&[f32]> = left.chunks(depth).collect();
        add_product(&a, &b, width, width, &mut whole, width).unwrap();
        let mut parts = start;
        for from in (0..depth).step_by(16) {
            let a: Vec<&[f32]> = left.chunks(depth).map(|r| &r[from..from + 16]).collect();
            add_product(&a, &b[from * width..], width, width, &mut parts, width).unwrap();
        }
        assert_eq!(bits(&whole), bits(&parts));
    }

    #[test]
    fn non_finite_numbers_reach_only_their_own_sums() {
        let mut left = numbers(3 * 16, 21);
        left[16 + 5] = f32::INFINITY;
        let b = vec![0.5f32; 16 * 8];
        let a: Vec<&[f32]> = left.chunks(16).collect();
        let mut c = vec![0.0f32; 3 * 8];
        add_product(&a, &b, 8, 8, &mut c, 8).unwrap();
        assert!(c[..8].iter().chain(&c[16..]).all(|v| v.is_finite()));
        assert!(c[8..16].iter().all(|v| !v.is_finite()));
    }

    #[test]
    fn turn_copies_every_element_once() {
        for (rows, cols) in [(1, 1), (8, 8), (16, 40), (11, 13), (3, 64), (64, 5)] {
            let (src_stride, dst_stride) = (cols + 1, rows + 3);
            let src: Vec<f32> = (0..rows * src_stride).map(|v| v as f32).collect();
            let mut dst = vec![-1.0f32; cols * dst_stride];
            turn(&src, src_stride, rows, cols, &mut dst, dst_stride).unwrap();
            for (at, v) in dst.iter().enumerate() {
                let (j, i) = (at / dst_stride, at % dst_stride);
                let want = if i < rows {
                    src[i * src_stride + j]
                } else {
                    -1.0
                };
                assert_eq!(*v, want, "{rows} x {cols}, column {j}, row {i}");
            }
        }
    }

    #[test]
    fn wrong_sizes_are_refused_and_nothing_is_written() {
        let x = [1.0f32; 16];
        let b = [1.0f32; 16 * 8];
        let mut c = [0.0f32; 16];
        let a: [&[f32]; 2] = [&x, &x];
        // Different lengths, a short right matrix, a short result, overlapping results, an overflowing stride.
        assert!(add_product(&[&x, &x[1..]], &b, 8, 8, &mut c, 8).is_err());
        assert!(add_product(&a, &b[1..], 8, 8, &mut c, 8).is_err());
        assert!(add_product(&a, &b, 8, 8, &mut c[1..], 8).is_err());
        assert!(add_product(&a, &b, 8, 8, &mut c, 7).is_err());
        assert!(add_product(&a, &b, usize::MAX, 8, &mut c, 8).is_err());
        assert!(add_product(&a, &b, 8, 8, &mut c, usize::MAX).is_err());
        assert_eq!(c, [0.0; 16]);
        // Empty products are no work, not an error.
        add_product(&[], &b, 8, 8, &mut c, 8).unwrap();
        add_product(&a, &b, 8, 0, &mut c, 8).unwrap();
        add_product(&[&[], &[]], &[], 8, 8, &mut c, 8).unwrap();
        assert_eq!(c, [0.0; 16]);
        assert!(turn(&b, 8, 16, 8, &mut [0.0; 127], 16).is_err());
        assert!(turn(&b[1..], 8, 16, 8, &mut [0.0; 128], 16).is_err());
        assert!(turn(&b, 8, 16, 8, &mut [0.0; 128], 15).is_err());
        assert!(turn(&b, usize::MAX, 16, 8, &mut [0.0; 128], 16).is_err());
    }
}
