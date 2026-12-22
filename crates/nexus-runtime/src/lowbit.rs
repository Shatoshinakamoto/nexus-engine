// =============================================================================
// File: crates/nexus-runtime/src/lowbit.rs
// Purpose: BML-1 (study docs/research/tpu-big-model-lessons.md). Matrix-vector kernels that run 1-3.5 bit GGML
//          block tensors (Q2_K, Q3_K, IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S, IQ4_XS) IN PLACE: each
//          256-weight block is decoded into a stack buffer inside the matvec and multiplied at once, so the weights
//          stay packed in memory. Before BML-1 these tensors were transcoded to Q8_0 at load (Q2_K/Q3_K/IQ4_XS) or
//          could not load at all (IQ1/IQ2/IQ3), which made a 3-bit model ~2.6x bigger in RAM and in bytes read per
//          token. The idea comes from the kaggle-tpu-lab GLM-5.3-Flash engine (MIT; no code copied), which keeps
//          3-bit experts packed and dequantizes inside the matmul.
// Inputs/Outputs: packed block bytes of one tensor (from a verified `.nexus` / direct-GGUF mapping, still treated
//          as untrusted file content) and f32 activations -> f32 outputs.
// Trust boundaries: tensor bytes come from model files on disk (untrusted); activations are engine-internal.
// Security controls:
//   - CWE-125 / CWE-787: every length (rows, cols, bytes, inputs, outputs) is checked with overflow-checked
//     arithmetic before any slicing; the per-block decoders re-check their exact block geometry
//     (`nexus_ollama::quant::dequantize_block_into`) and mask every codebook index (`iq_dequant`).
//   - CWE-190: checked multiplication for all size products.
//   - CWE-400: the multi-input form is bounded by [`MULTI_MAX`] inputs and uses a fixed-size stack buffer.
//   - CWE-1068: the decoders are the ggml-oracle-checked ones (`nexus-ollama/tests/iq_oracle.rs`); the kernels are
//     tested against a plain "dequantize whole tensor, then f32 matvec" reference in `tests/bml1_lowbit_matvec.rs`.
// Dependencies: `nexus-ollama` (block decoders, `LowBitKind`), no new crates. The dot product is plain Rust that
//          the compiler vectorises; the AVX2 copy only widens the vectors (no FMA), so both give the same bits.
// =============================================================================

use crate::{Result, RuntimeError};
use nexus_ollama::iq_dequant::{iq_groups, IqGroup, IqQuantKind};
use nexus_ollama::quant::{dequantize_block_into, iq_kind};
use nexus_ollama::LowBitKind;

/// Weights per low-bit block (every kind uses the 256-weight K-quant super-block).
pub const LOWBIT_BLOCK: usize = 256;

/// Most inputs one multi-input call serves (same bound as the K-quant multi kernels).
pub const MULTI_MAX: usize = 8;

/// Number of 8-lane accumulators per dot product (fixed, so results never depend on the machine).
const LANES: usize = 8;

/// Checks `rows x cols` against the packed bytes and returns the bytes of one row.
///
/// # Errors
/// Zero sizes, `cols` not a multiple of 256, an overflowing size, or a byte length that does not match exactly.
fn row_bytes(kind: LowBitKind, rows: usize, cols: usize, data: &[u8]) -> Result<usize> {
    if rows == 0
        || cols == 0
        || !cols.is_multiple_of(LOWBIT_BLOCK)
        || kind.block_elems() != LOWBIT_BLOCK
    {
        return Err(RuntimeError::Format(format!(
            "{} matvec needs non-zero rows and cols a multiple of {LOWBIT_BLOCK} (got {rows} x {cols})",
            kind.as_str()
        )));
    }
    // SECURITY: overflow-checked size products before any slicing (CWE-190, CWE-125).
    let rb = (cols / LOWBIT_BLOCK)
        .checked_mul(kind.block_bytes())
        .ok_or_else(|| RuntimeError::Format("low-bit row size overflow".into()))?;
    let total = rb
        .checked_mul(rows)
        .ok_or_else(|| RuntimeError::Format("low-bit tensor size overflow".into()))?;
    if data.len() != total {
        return Err(RuntimeError::Format(format!(
            "{} tensor has {} bytes, {rows} x {cols} needs {total}",
            kind.as_str(),
            data.len()
        )));
    }
    Ok(rb)
}

/// Plain dot product of one decoded block with its slice of `x`, in a fixed lane order.
#[inline(always)]
fn dot_block(w: &[f32; LOWBIT_BLOCK], x: &[f32], acc: &mut [f32; LANES]) {
    for (wc, xc) in w
        .as_chunks::<LANES>()
        .0
        .iter()
        .zip(x.as_chunks::<LANES>().0)
    {
        for l in 0..LANES {
            acc[l] += wc[l] * xc[l];
        }
    }
}

/// Fixed-order reduction of the lane accumulators.
#[inline(always)]
fn reduce(acc: &[f32; LANES]) -> f32 {
    ((acc[0] + acc[4]) + (acc[1] + acc[5])) + ((acc[2] + acc[6]) + (acc[3] + acc[7]))
}

/// Decodes one block (the shared oracle-checked decoder) into `buf`.
#[inline(always)]
fn decode(kind: LowBitKind, blk: &[u8], buf: &mut [f32; LOWBIT_BLOCK]) -> Result<()> {
    dequantize_block_into(kind.ggml_type(), blk, buf)
        .map_err(|e| RuntimeError::Format(format!("{} block: {e}", kind.as_str())))
}

/// The grid-codebook kind when `kind` has a group form (IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S), else `None`.
fn group_kind(kind: LowBitKind) -> Option<IqQuantKind> {
    match iq_kind(kind.ggml_type())? {
        k @ (IqQuantKind::Iq2Xxs
        | IqQuantKind::Iq2Xs
        | IqQuantKind::Iq2S
        | IqQuantKind::Iq3Xxs
        | IqQuantKind::Iq3S) => Some(k),
        _ => None,
    }
}

/// Splits one block into its 32 groups (oracle-equivalent: see `iq_dequant::iq_groups`).
#[inline(always)]
fn groups_of(kind: IqQuantKind, blk: &[u8], g: &mut [IqGroup; 32]) -> Result<()> {
    match iq_groups(kind, blk, g) {
        Ok(true) => Ok(()),
        Ok(false) => Err(RuntimeError::Format(format!("{kind:?} has no group form"))),
        Err(e) => Err(RuntimeError::Format(format!("{kind:?} block: {e}"))),
    }
}

/// Portable fused group dot: weight `j` = `scale * byte_j` negated when sign bit `j` is set, times `x[j]`, added to
/// lane `j`. The same operations in the same order as decode-then-[`dot_block`], so the same bits.
#[inline(always)]
fn dot_groups(g: &[IqGroup; 32], x: &[f32], acc: &mut [f32; LANES]) {
    for (grp, xc) in g.iter().zip(x.as_chunks::<LANES>().0) {
        let bytes = grp.grid.to_le_bytes();
        for l in 0..LANES {
            let mut w = grp.scale * bytes[l] as f32;
            if grp.signs & (1 << l) != 0 {
                w = -w;
            }
            acc[l] += w * xc[l];
        }
    }
}

/// Rows of the one-input kernel (generic body; the AVX2 copy below only changes the vector width).
#[inline(always)]
fn rows_body(kind: LowBitKind, rb: usize, data: &[u8], x: &[f32], out: &mut [f32]) -> Result<()> {
    let bb = kind.block_bytes();
    if let Some(gk) = group_kind(kind) {
        let mut g = [IqGroup::default(); 32];
        for (row, o) in data.chunks_exact(rb).zip(out.iter_mut()) {
            let mut acc = [0.0f32; LANES];
            for (blk, xs) in row.chunks_exact(bb).zip(x.as_chunks::<LOWBIT_BLOCK>().0) {
                groups_of(gk, blk, &mut g)?;
                dot_groups(&g, xs, &mut acc);
            }
            *o = reduce(&acc);
        }
        return Ok(());
    }
    let mut buf = [0.0f32; LOWBIT_BLOCK];
    for (row, o) in data.chunks_exact(rb).zip(out.iter_mut()) {
        let mut acc = [0.0f32; LANES];
        for (blk, xs) in row.chunks_exact(bb).zip(x.as_chunks::<LOWBIT_BLOCK>().0) {
            decode(kind, blk, &mut buf)?;
            dot_block(&buf, xs, &mut acc);
        }
        *o = reduce(&acc);
    }
    Ok(())
}

/// Rows of the multi-input kernel: each block is decoded ONCE and multiplied with every input.
#[inline(always)]
fn rows_body_multi(
    kind: LowBitKind,
    rb: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Result<()> {
    let bb = kind.block_bytes();
    let n = xs.len();
    if let Some(gk) = group_kind(kind) {
        let mut g = [IqGroup::default(); 32];
        for (ri, row) in data.chunks_exact(rb).enumerate() {
            let mut acc = [[0.0f32; LANES]; MULTI_MAX];
            for (bi, blk) in row.chunks_exact(bb).enumerate() {
                groups_of(gk, blk, &mut g)?;
                let c0 = bi * LOWBIT_BLOCK;
                for (a, x) in acc[..n].iter_mut().zip(xs) {
                    dot_groups(&g, &x[c0..c0 + LOWBIT_BLOCK], a);
                }
            }
            for (o, a) in outs.iter_mut().zip(&acc[..n]) {
                o[ri] = reduce(a);
            }
        }
        return Ok(());
    }
    let mut buf = [0.0f32; LOWBIT_BLOCK];
    for (ri, row) in data.chunks_exact(rb).enumerate() {
        let mut acc = [[0.0f32; LANES]; MULTI_MAX];
        for (bi, blk) in row.chunks_exact(bb).enumerate() {
            decode(kind, blk, &mut buf)?;
            let c0 = bi * LOWBIT_BLOCK;
            for (a, x) in acc[..n].iter_mut().zip(xs) {
                dot_block(&buf, &x[c0..c0 + LOWBIT_BLOCK], a);
            }
        }
        for (o, a) in outs.iter_mut().zip(&acc[..n]) {
            o[ri] = reduce(a);
        }
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use super::*;
    use std::arch::x86_64::*;

    /// AVX2 form of [`dot_groups`]: widen 8 grid bytes to f32, multiply by the scale, flip the sign bit of the
    /// lanes whose sign bit is set (exactly a negation), multiply by `x` and add (no FMA), lane by lane. Same bits.
    ///
    /// # Safety
    /// AVX2 must be available; `x` has at least 256 values (checked by the caller).
    #[target_feature(enable = "avx2")]
    unsafe fn dot_groups_avx2(g: &[IqGroup; 32], x: &[f32], acc: &mut __m256) {
        let bits = _mm256_setr_epi32(1, 2, 4, 8, 16, 32, 64, 128);
        let sign = _mm256_set1_epi32(i32::MIN);
        for (grp, xc) in g.iter().zip(x.as_chunks::<LANES>().0) {
            let b = _mm_cvtsi64_si128(grp.grid as i64);
            let gf = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(b));
            let w = _mm256_mul_ps(_mm256_set1_ps(grp.scale), gf);
            let sb = _mm256_set1_epi32(grp.signs as i32);
            let m = _mm256_cmpeq_epi32(_mm256_and_si256(sb, bits), bits);
            let w = _mm256_xor_ps(w, _mm256_castsi256_ps(_mm256_and_si256(m, sign)));
            // SAFETY: `xc` is a `&[f32; 8]` (as_chunks), so 8 floats are readable.
            *acc = _mm256_add_ps(*acc, _mm256_mul_ps(w, _mm256_loadu_ps(xc.as_ptr())));
        }
    }

    /// Lane values of an AVX2 accumulator, for the shared fixed-order [`reduce`].
    #[target_feature(enable = "avx2")]
    unsafe fn lanes(v: __m256) -> [f32; LANES] {
        let mut a = [0.0f32; LANES];
        _mm256_storeu_ps(a.as_mut_ptr(), v);
        a
    }

    /// # Safety
    /// AVX2 must be available; all slices were size-checked by the caller.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn group_rows(
        gk: IqQuantKind,
        bb: usize,
        rb: usize,
        data: &[u8],
        x: &[f32],
        out: &mut [f32],
    ) -> Result<()> {
        let mut g = [IqGroup::default(); 32];
        for (row, o) in data.chunks_exact(rb).zip(out.iter_mut()) {
            let mut acc = _mm256_setzero_ps();
            for (blk, xs) in row.chunks_exact(bb).zip(x.as_chunks::<LOWBIT_BLOCK>().0) {
                groups_of(gk, blk, &mut g)?;
                dot_groups_avx2(&g, xs, &mut acc);
            }
            *o = reduce(&lanes(acc));
        }
        Ok(())
    }

    /// # Safety
    /// As [`group_rows`].
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn group_rows_multi(
        gk: IqQuantKind,
        bb: usize,
        rb: usize,
        data: &[u8],
        xs: &[&[f32]],
        outs: &mut [&mut [f32]],
    ) -> Result<()> {
        let n = xs.len();
        let mut g = [IqGroup::default(); 32];
        for (ri, row) in data.chunks_exact(rb).enumerate() {
            let mut acc = [_mm256_setzero_ps(); MULTI_MAX];
            for (bi, blk) in row.chunks_exact(bb).enumerate() {
                groups_of(gk, blk, &mut g)?;
                let c0 = bi * LOWBIT_BLOCK;
                for (a, x) in acc[..n].iter_mut().zip(xs) {
                    dot_groups_avx2(&g, &x[c0..c0 + LOWBIT_BLOCK], a);
                }
            }
            for (o, a) in outs.iter_mut().zip(&acc[..n]) {
                o[ri] = reduce(&lanes(*a));
            }
        }
        Ok(())
    }

    /// # Safety
    /// The caller checks that the CPU has AVX2. All slices were size-checked by the caller.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn rows(
        kind: LowBitKind,
        rb: usize,
        data: &[u8],
        x: &[f32],
        out: &mut [f32],
    ) -> Result<()> {
        rows_body(kind, rb, data, x, out)
    }

    /// # Safety
    /// As [`rows`].
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn rows_multi(
        kind: LowBitKind,
        rb: usize,
        data: &[u8],
        xs: &[&[f32]],
        outs: &mut [&mut [f32]],
    ) -> Result<()> {
        rows_body_multi(kind, rb, data, xs, outs)
    }
}

/// True when the AVX2 copy runs (`NEXUS_LOWBIT_PORTABLE=1` forces the portable copy for A/B; same bits).
fn use_avx2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::env::var("NEXUS_LOWBIT_PORTABLE").map_or(true, |v| v != "1")
            && std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// `out = W x` for a row-major in-place low-bit matrix (`rows x cols`, `cols` a multiple of 256).
///
/// # Parameters
/// - `kind`: the GGML block type of `data`.
/// - `rows`, `cols`: matrix shape; `data` holds exactly `rows * cols / 256` blocks.
/// - `x`: `cols` activations; `out`: `rows` outputs.
///
/// # Errors
/// Any size mismatch, or a block the decoder refuses. Nothing is written past `out`.
///
/// # Security
/// All sizes are checked before slicing (CWE-125, CWE-190, CWE-787).
pub fn matvec_lowbit(
    kind: LowBitKind,
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<()> {
    let rb = row_bytes(kind, rows, cols, data)?;
    // SECURITY: vector lengths must match the shape exactly (CWE-125 / CWE-787).
    if x.len() != cols || out.len() != rows {
        return Err(RuntimeError::Format(format!(
            "{} matvec: x has {} (needs {cols}), out has {} (needs {rows})",
            kind.as_str(),
            x.len(),
            out.len()
        )));
    }
    if use_avx2() {
        #[cfg(target_arch = "x86_64")]
        {
            if let Some(gk) = group_kind(kind) {
                // SAFETY: AVX2 was detected by `use_avx2`; every length was checked above.
                return unsafe { avx2::group_rows(gk, kind.block_bytes(), rb, data, x, out) };
            }
            // SAFETY: as above.
            return unsafe { avx2::rows(kind, rb, data, x, out) };
        }
    }
    rows_body(kind, rb, data, x, out)
}

/// `outs[i] = W xs[i]` for up to [`MULTI_MAX`] inputs, decoding every block once (batched decode, speculative
/// verify windows, prefill chunks). Each output has exactly the bits of [`matvec_lowbit`] for that input.
///
/// # Errors
/// No inputs, more than [`MULTI_MAX`], mismatched counts or lengths, or a refused block.
///
/// # Security
/// As [`matvec_lowbit`]; at most [`MULTI_MAX`] inputs (CWE-400).
pub fn matvec_lowbit_multi(
    kind: LowBitKind,
    rows: usize,
    cols: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Result<()> {
    let rb = row_bytes(kind, rows, cols, data)?;
    if xs.is_empty() || xs.len() > MULTI_MAX || xs.len() != outs.len() {
        return Err(RuntimeError::Format(format!(
            "{} multi matvec takes 1..={MULTI_MAX} matching inputs and outputs (got {} / {})",
            kind.as_str(),
            xs.len(),
            outs.len()
        )));
    }
    // SECURITY: every input and output must match the shape exactly (CWE-125 / CWE-787).
    if xs.iter().any(|x| x.len() != cols) || outs.iter().any(|o| o.len() != rows) {
        return Err(RuntimeError::Format(format!(
            "{} multi matvec: an input or output does not match {rows} x {cols}",
            kind.as_str()
        )));
    }
    if use_avx2() {
        #[cfg(target_arch = "x86_64")]
        {
            if let Some(gk) = group_kind(kind) {
                // SAFETY: AVX2 was detected by `use_avx2`; every length was checked above.
                return unsafe {
                    avx2::group_rows_multi(gk, kind.block_bytes(), rb, data, xs, outs)
                };
            }
            // SAFETY: as above.
            return unsafe { avx2::rows_multi(kind, rb, data, xs, outs) };
        }
    }
    rows_body_multi(kind, rb, data, xs, outs)
}

/// Decodes one row of an in-place low-bit table (embedding lookups), with the same decoder as the kernels.
///
/// # Errors
/// As [`matvec_lowbit`], or `row >= rows`.
pub fn decode_row(
    kind: LowBitKind,
    rows: usize,
    cols: usize,
    data: &[u8],
    row: usize,
    out: &mut [f32],
) -> Result<()> {
    let rb = row_bytes(kind, rows, cols, data)?;
    if row >= rows || out.len() != cols {
        return Err(RuntimeError::Format(format!(
            "{} row {row} of {rows} (out {} of {cols})",
            kind.as_str(),
            out.len()
        )));
    }
    let slice = &data[row * rb..(row + 1) * rb];
    let mut buf = [0.0f32; LOWBIT_BLOCK];
    for (blk, dst) in slice
        .chunks_exact(kind.block_bytes())
        .zip(out.as_chunks_mut::<LOWBIT_BLOCK>().0)
    {
        decode(kind, blk, &mut buf)?;
        dst.copy_from_slice(&buf);
    }
    Ok(())
}
