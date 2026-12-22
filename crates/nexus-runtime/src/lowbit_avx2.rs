// =============================================================================
// File: crates/nexus-runtime/src/lowbit_avx2.rs
// Security: untrusted model bytes are only read through fixed-size, length-checked arrays (CWE-125, CWE-787);
//          details under "Security controls" below.
// Purpose: BML-1b. AVX2 kernels behind `lowbit.rs` for all ten in-place low-bit GGML kinds. The first version (BML-1)
//          had fused kernels only for IQ2_*/IQ3_*; Q2_K, Q3_K, IQ1_* and IQ4_XS decoded every block to 256 floats in
//          scalar code first (0.8-1.2 Gweights/s). Here each kind has a "form": a small unpacked view of one block
//          from which 16 weights at a time are rebuilt in registers and multiplied at once.
//          - Q2_K / Q3_K: the 4 (or 8) possible weight values of a 16-weight sub-block are computed once and picked
//            with a permute by the 2-bit (3-bit) codes.
//          - IQ4_XS: codebook bytes by shuffle, then widened and scaled.
//          - IQ1_*: signed grid bytes + delta, scaled. IQ2_* / IQ3_*: grid bytes, scaled, sign flipped.
// Exact bits: every weight is computed with the same float operations as the ggml-oracle-checked block decoder, and is
//          multiplied and added (no FMA) in the same 8 fixed lanes and the same order as the portable kernel. The
//          results are therefore bit-identical to "decode, then dot" (tested), not merely close.
//          Speed comes from rebuilding weights in registers and from running two rows side by side: each row keeps
//          its own accumulator, so its sum is unchanged while the CPU no longer waits for one add at a time.
// Inputs/Outputs: packed block bytes (untrusted model file content) and f32 activations -> f32 outputs.
// Trust boundaries: block bytes come from model files; sizes were checked by `lowbit.rs` before the call.
// Security controls:
//   - CWE-125 / CWE-787: each form converts its block to a fixed-size array reference first (exact length or error),
//     so every SIMD load reads inside an array of known size; table indexes are masked; permutes and shuffles cannot
//     read memory whatever the codes are. Rows, blocks and activations are walked with `chunks_exact` / `as_chunks`.
//   - CWE-1105 / CWE-758: every function needs AVX2 and is `unsafe`; `lowbit.rs` calls them only after a runtime
//     CPU check.
// Dependencies: `nexus-ollama` (grids, codebook, f16 decoding), `std::arch`; no new crates.
// =============================================================================

use crate::lowbit::{groups_of, reduce, LANES, LOWBIT_BLOCK, MULTI_MAX};
use crate::{Result, RuntimeError};
use nexus_ollama::iq_dequant::{iq1_groups, Iq1Group, IqGroup, IqQuantKind};
use nexus_ollama::quant::{f16_to_f32, iq_kind, IQ4_NL_VALUES};
use nexus_ollama::LowBitKind;
use std::arch::x86_64::*;

/// Weights rebuilt per [`Form::weights`] call (a Q2_K / Q3_K scale covers exactly 16 weights).
const STEP: usize = 16;

/// Rows run side by side by the one-input kernel. Two independent accumulators hide the add latency; four gave no
/// steady gain on the test machine and need more registers than AVX2 has.
const ROWS: usize = 2;

/// Fixed-size view of a block.
///
/// # Security
/// Wrong lengths fail closed here, before any SIMD load (CWE-125).
#[inline(always)]
fn exact<const N: usize>(blk: &[u8]) -> Result<&[u8; N]> {
    blk.try_into().map_err(|_| {
        RuntimeError::Format(format!("low-bit block has {} bytes, needs {N}", blk.len()))
    })
}

/// One block kind unpacked just far enough to rebuild its weights in registers.
trait Form {
    /// Empty form for `kind`.
    fn new(kind: LowBitKind) -> Self;

    /// Unpacks one block.
    ///
    /// # Errors
    /// A block of the wrong size.
    ///
    /// # Safety
    /// AVX2 must be available.
    unsafe fn load(&mut self, blk: &[u8]) -> Result<()>;

    /// Weights `16 s .. 16 s + 16` of the loaded block, with exactly the decoder's bits. `s` is masked to `0..16`.
    ///
    /// # Safety
    /// AVX2 must be available.
    unsafe fn weights(&self, s: usize) -> (__m256, __m256);
}

/// Widens 8 bytes to 8 u32 lanes.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn widen(p: &[u8; 8]) -> __m256i {
    // SAFETY: reads exactly the 8 bytes of `p`.
    _mm256_cvtepu8_epi32(_mm_loadl_epi64(p.as_ptr() as *const __m128i))
}

/// Picks `table[code]` for 16 weights: each byte of `lo` / `hi` holds its code at bit `shift`. Only the low 3 bits of
/// a lane select, so higher bits need no mask and no code can select outside the 8-entry register.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn pick(table: __m256, lo: &[u8; 8], hi: &[u8; 8], shift: usize) -> (__m256, __m256) {
    let sh = _mm256_set1_epi32(shift as i32);
    (
        _mm256_permutevar8x32_ps(table, _mm256_srlv_epi32(widen(lo), sh)),
        _mm256_permutevar8x32_ps(table, _mm256_srlv_epi32(widen(hi), sh)),
    )
}

/// Q2_K: 16 sub-blocks of 16 weights, weight = `d_s * code - m_s` with 2-bit codes.
struct Q2k {
    /// Code bytes in groups of 8; one byte carries weights `l`, `l + 32`, `l + 64`, `l + 96` of its 128-weight half.
    codes: [[u8; 8]; 8],
    /// Scale and minimum per sub-block.
    scale: [f32; 16],
    min: [f32; 16],
}

impl Form for Q2k {
    #[inline(always)]
    fn new(_: LowBitKind) -> Self {
        Q2k {
            codes: [[0; 8]; 8],
            scale: [0.0; 16],
            min: [0.0; 16],
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn load(&mut self, blk: &[u8]) -> Result<()> {
        // Layout: scales[16] (low nibble scale, high nibble minimum), qs[64], d (f16), dmin (f16).
        let b: &[u8; 84] = exact(blk)?;
        let d = f16_to_f32(u16::from_le_bytes([b[80], b[81]]));
        let dmin = f16_to_f32(u16::from_le_bytes([b[82], b[83]]));
        // SAFETY: loads bytes 0..16 of the 84; `scale` and `min` hold 16 floats each, stored as 0..8 and 8..16.
        let sc = _mm_loadu_si128(b.as_ptr() as *const __m128i);
        let nibble = _mm_set1_epi8(15);
        let (dv, mv) = (_mm256_set1_ps(d), _mm256_set1_ps(dmin));
        for (f, codes, out) in [
            (dv, _mm_and_si128(sc, nibble), &mut self.scale),
            (
                mv,
                _mm_and_si128(_mm_srli_epi16::<4>(sc), nibble),
                &mut self.min,
            ),
        ] {
            let lo = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(codes));
            let hi = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128::<8>(codes)));
            _mm256_storeu_ps(out.as_mut_ptr(), _mm256_mul_ps(f, lo));
            _mm256_storeu_ps(out.as_mut_ptr().add(8), _mm256_mul_ps(f, hi));
        }
        for (dst, src) in self.codes.iter_mut().zip(b[16..80].as_chunks::<8>().0) {
            dst.copy_from_slice(src);
        }
        Ok(())
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn weights(&self, s: usize) -> (__m256, __m256) {
        let s = s & 15;
        // The four possible weights, twice, so bit 2 of a lane (a neighbour's code) does not matter.
        let values = _mm256_setr_ps(0.0, 1.0, 2.0, 3.0, 0.0, 1.0, 2.0, 3.0);
        let table = _mm256_sub_ps(
            _mm256_mul_ps(_mm256_set1_ps(self.scale[s]), values),
            _mm256_set1_ps(self.min[s]),
        );
        // Sub-blocks 0..8 use bytes 0..32 (two per 2-bit plane), 8..16 use bytes 32..64.
        let g = (s >> 3) * 4 + (s & 1) * 2;
        pick(
            table,
            &self.codes[g],
            &self.codes[g + 1],
            2 * ((s >> 1) & 3),
        )
    }
}

/// Q3_K: 16 sub-blocks of 16 weights, weight = `d_s * (code - 4)` with 3-bit codes (2 low bits + the `hmask` bit).
struct Q3k {
    /// Code bytes in groups of 8: 4 planes of 32 bytes, low nibble = code of an even 2-bit plane, high = odd plane.
    codes: [[u8; 8]; 16],
    /// Scale per sub-block.
    scale: [f32; 16],
}

impl Form for Q3k {
    #[inline(always)]
    fn new(_: LowBitKind) -> Self {
        Q3k {
            codes: [[0; 8]; 16],
            scale: [0.0; 16],
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn load(&mut self, blk: &[u8]) -> Result<()> {
        // Layout: hmask[32], qs[64], scales[12] (sixteen 6-bit values), d (f16).
        let b: &[u8; 110] = exact(blk)?;
        let d = f16_to_f32(u16::from_le_bytes([b[108], b[109]]));

        // Sixteen 6-bit scales: low 4 bits in bytes 96..104, high 2 bits in bytes 104..108 (as in ggml).
        let word = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let (a0, a1, top) = (word(96), word(100), word(104));
        let (k1, k2) = (0x0303_0303u32, 0x0f0f_0f0fu32);
        let six = _mm_setr_epi32(
            ((a0 & k2) | ((top & k1) << 4)) as i32,
            ((a1 & k2) | (((top >> 2) & k1) << 4)) as i32,
            (((a0 >> 4) & k2) | (((top >> 4) & k1) << 4)) as i32,
            (((a1 >> 4) & k2) | (((top >> 6) & k1) << 4)) as i32,
        );
        let six = _mm_sub_epi8(six, _mm_set1_epi8(32));
        let dv = _mm256_set1_ps(d);
        let lo = _mm256_mul_ps(dv, _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(six)));
        let hi = _mm256_mul_ps(
            dv,
            _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_srli_si128::<8>(six))),
        );
        // SAFETY: `scale` holds 16 floats; the two stores cover 0..8 and 8..16.
        _mm256_storeu_ps(self.scale.as_mut_ptr(), lo);
        _mm256_storeu_ps(self.scale.as_mut_ptr().add(8), hi);

        // Join each 2-bit code with its high bit. A nibble of `qs` holds two codes and spreads to `c0 | c1 << 4`; a
        // nibble of `hmask` holds four high bits: the first two belong to the first plane, the last two to the next.
        let nibble = _mm256_set1_epi8(15);
        let spread = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0, 1, 2, 3, 16, 17, 18, 19, 32, 33, 34, 35, 48, 49, 50, 51,
        ));
        let high01 = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0, 4, 64, 68, 0, 4, 64, 68, 0, 4, 64, 68, 0, 4, 64, 68,
        ));
        let high23 = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0, 0, 0, 0, 4, 4, 4, 4, 64, 64, 64, 64, 68, 68, 68, 68,
        ));
        // SAFETY: `b` has 110 bytes; loads cover 0..32, 32..64 and 64..96.
        let hmask = _mm256_loadu_si256(b.as_ptr() as *const __m256i);
        let hm = [
            _mm256_and_si256(hmask, nibble),
            _mm256_and_si256(_mm256_srli_epi16::<4>(hmask), nibble),
        ];
        let out = self.codes.as_mut_ptr() as *mut __m256i;
        for (n, h) in hm.into_iter().enumerate() {
            let q = _mm256_loadu_si256(b.as_ptr().add(32 + 32 * n) as *const __m256i);
            let q01 = _mm256_and_si256(q, nibble);
            let q23 = _mm256_and_si256(_mm256_srli_epi16::<4>(q), nibble);
            let p01 = _mm256_or_si256(
                _mm256_shuffle_epi8(spread, q01),
                _mm256_shuffle_epi8(high01, h),
            );
            let p23 = _mm256_or_si256(
                _mm256_shuffle_epi8(spread, q23),
                _mm256_shuffle_epi8(high23, h),
            );
            // SAFETY: `codes` is 128 contiguous bytes = 4 x 32; `n` is 0 or 1 (CWE-787).
            _mm256_storeu_si256(out.add(2 * n), p01);
            _mm256_storeu_si256(out.add(2 * n + 1), p23);
        }
        Ok(())
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn weights(&self, s: usize) -> (__m256, __m256) {
        let s = s & 15;
        let values = _mm256_setr_ps(-4.0, -3.0, -2.0, -1.0, 0.0, 1.0, 2.0, 3.0);
        let table = _mm256_mul_ps(_mm256_set1_ps(self.scale[s]), values);
        let g = (s >> 2) * 4 + (s & 1) * 2;
        // Odd 2-bit planes sit in the high nibble.
        pick(table, &self.codes[g], &self.codes[g + 1], 2 * (s & 2))
    }
}

/// IQ4_XS: 8 sub-blocks of 32 weights, weight = `scale * codebook[nibble]`.
struct Iq4xs {
    /// Codebook values in weight order, in groups of 8.
    values: [[i8; 8]; 32],
    /// Scale per 32-weight sub-block.
    scale: [f32; 8],
}

impl Form for Iq4xs {
    #[inline(always)]
    fn new(_: LowBitKind) -> Self {
        Iq4xs {
            values: [[0; 8]; 32],
            scale: [0.0; 8],
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn load(&mut self, blk: &[u8]) -> Result<()> {
        // Layout: d (f16), scales_h (u16), scales_l[4], qs[128].
        let b: &[u8; 136] = exact(blk)?;
        let d = f16_to_f32(u16::from_le_bytes([b[0], b[1]]));
        let top = u16::from_le_bytes([b[2], b[3]]) as i32;
        for s in 0..8 {
            let low = ((b[4 + s / 2] >> (4 * (s % 2))) & 0xf) as i32;
            self.scale[s] = d * ((low | (((top >> (2 * s)) & 3) << 4)) - 32) as f32;
        }
        // SAFETY: the codebook has exactly 16 bytes.
        let book = _mm_loadu_si128(IQ4_NL_VALUES.as_ptr() as *const __m128i);
        let nibble = _mm_set1_epi8(15);
        let out = self.values.as_mut_ptr() as *mut __m128i;
        for s in 0..8 {
            // SAFETY: reads bytes 8 + 16 s .. 24 + 16 s <= 136; writes 16-byte slots 2 s and 2 s + 1 of the 16 slots
            // in `values` (256 bytes) (CWE-125 / CWE-787).
            let q = _mm_loadu_si128(b.as_ptr().add(8 + 16 * s) as *const __m128i);
            let lo = _mm_and_si128(q, nibble);
            let hi = _mm_and_si128(_mm_srli_epi16::<4>(q), nibble);
            _mm_storeu_si128(out.add(2 * s), _mm_shuffle_epi8(book, lo));
            _mm_storeu_si128(out.add(2 * s + 1), _mm_shuffle_epi8(book, hi));
        }
        Ok(())
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn weights(&self, s: usize) -> (__m256, __m256) {
        let s = s & 15;
        let scale = _mm256_set1_ps(self.scale[s / 2]);
        // SAFETY: each load reads exactly one 8-byte group; the index is at most 31.
        let v0 = _mm_loadl_epi64(self.values[2 * s].as_ptr() as *const __m128i);
        let v1 = _mm_loadl_epi64(self.values[2 * s + 1].as_ptr() as *const __m128i);
        (
            _mm256_mul_ps(scale, _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v0))),
            _mm256_mul_ps(scale, _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v1))),
        )
    }
}

/// IQ1_S / IQ1_M: 32 groups of 8 weights, weight = `scale * (grid + delta)`.
struct Iq1 {
    kind: IqQuantKind,
    groups: [Iq1Group; 32],
}

impl Form for Iq1 {
    #[inline(always)]
    fn new(kind: LowBitKind) -> Self {
        Iq1 {
            kind: if kind == LowBitKind::Iq1M {
                IqQuantKind::Iq1M
            } else {
                IqQuantKind::Iq1S
            },
            groups: [Iq1Group::default(); 32],
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn load(&mut self, blk: &[u8]) -> Result<()> {
        // SECURITY: checks the exact block size and masks every grid index (CWE-125, CWE-129).
        iq1_groups(self.kind, blk, &mut self.groups)
            .map_err(|e| RuntimeError::Format(format!("{:?} block: {e}", self.kind)))
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn weights(&self, s: usize) -> (__m256, __m256) {
        let s = s & 15;
        let one = |g: &Iq1Group| {
            let v = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_cvtsi64_si128(g.grid as i64)));
            _mm256_mul_ps(
                _mm256_set1_ps(g.scale),
                _mm256_add_ps(v, _mm256_set1_ps(g.delta)),
            )
        };
        (one(&self.groups[2 * s]), one(&self.groups[2 * s + 1]))
    }
}

/// IQ2_* / IQ3_*: 32 groups of 8 weights, weight = `scale * grid`, negated where the sign bit is set.
struct Iq23 {
    kind: IqQuantKind,
    groups: [IqGroup; 32],
}

impl Form for Iq23 {
    #[inline(always)]
    fn new(kind: LowBitKind) -> Self {
        Iq23 {
            // Every kind routed here is an IQ kind; `groups_of` refuses one without a group form.
            kind: iq_kind(kind.ggml_type()).unwrap_or(IqQuantKind::Iq4Nl),
            groups: [IqGroup::default(); 32],
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn load(&mut self, blk: &[u8]) -> Result<()> {
        groups_of(self.kind, blk, &mut self.groups)
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn weights(&self, s: usize) -> (__m256, __m256) {
        let s = s & 15;
        let bits = _mm256_setr_epi32(1, 2, 4, 8, 16, 32, 64, 128);
        let sign = _mm256_set1_epi32(i32::MIN);
        let one = |g: &IqGroup| {
            let v = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_cvtsi64_si128(g.grid as i64)));
            let w = _mm256_mul_ps(_mm256_set1_ps(g.scale), v);
            let set = _mm256_and_si256(_mm256_set1_epi32(g.signs as i32), bits);
            let neg = _mm256_and_si256(_mm256_cmpeq_epi32(set, bits), sign);
            // Flipping the sign bit is exactly a negation.
            _mm256_xor_ps(w, _mm256_castsi256_ps(neg))
        };
        (one(&self.groups[2 * s]), one(&self.groups[2 * s + 1]))
    }
}

/// `acc + w * x` for 16 weights, in weight order (two plain multiply-then-add steps, no FMA, as in the portable form).
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn step(acc: __m256, w: (__m256, __m256), x: (__m256, __m256)) -> __m256 {
    _mm256_add_ps(
        _mm256_add_ps(acc, _mm256_mul_ps(w.0, x.0)),
        _mm256_mul_ps(w.1, x.1),
    )
}

/// The 16 activations of one step.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn load_x(x: &[f32; STEP]) -> (__m256, __m256) {
    // SAFETY: reads exactly the 16 floats of `x`.
    (
        _mm256_loadu_ps(x.as_ptr()),
        _mm256_loadu_ps(x.as_ptr().add(LANES)),
    )
}

/// Lane values of an accumulator, for the shared fixed-order [`reduce`].
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn sum(v: __m256) -> f32 {
    let mut a = [0.0f32; LANES];
    // SAFETY: `a` holds exactly 8 floats.
    _mm256_storeu_ps(a.as_mut_ptr(), v);
    reduce(&a)
}

/// `R` rows at a time against one input. Each row's sum is computed exactly as if it ran alone.
///
/// # Safety
/// AVX2 must be available.
#[target_feature(enable = "avx2")]
unsafe fn rows_of<F: Form, const R: usize>(
    kind: LowBitKind,
    rb: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<()> {
    let bb = kind.block_bytes();
    let mut forms: [F; R] = std::array::from_fn(|_| F::new(kind));
    for (rows, o) in data.chunks_exact(rb * R).zip(out.as_chunks_mut::<R>().0) {
        let mut acc = [_mm256_setzero_ps(); R];
        for (bi, xb) in x.as_chunks::<LOWBIT_BLOCK>().0.iter().enumerate() {
            for (r, f) in forms.iter_mut().enumerate() {
                // SECURITY: a checked slice; `load` re-checks the exact block size (CWE-125).
                f.load(&rows[r * rb + bi * bb..r * rb + (bi + 1) * bb])?;
            }
            for (s, xs) in xb.as_chunks::<STEP>().0.iter().enumerate() {
                let xv = load_x(xs);
                for r in 0..R {
                    acc[r] = step(acc[r], forms[r].weights(s), xv);
                }
            }
        }
        for (o, a) in o.iter_mut().zip(acc) {
            *o = sum(a);
        }
    }
    Ok(())
}

/// All rows against one input: pairs of rows, then the odd one.
///
/// # Safety
/// AVX2 must be available.
#[target_feature(enable = "avx2")]
unsafe fn one_input<F: Form>(
    kind: LowBitKind,
    rb: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<()> {
    let paired = out.len() / ROWS * ROWS;
    let (head, tail) = data.split_at(paired * rb);
    let (out_head, out_tail) = out.split_at_mut(paired);
    rows_of::<F, ROWS>(kind, rb, head, x, out_head)?;
    rows_of::<F, 1>(kind, rb, tail, x, out_tail)
}

/// One row at a time against `N` inputs: every weight is rebuilt once and used `N` times.
///
/// # Safety
/// AVX2 must be available.
#[target_feature(enable = "avx2")]
unsafe fn n_inputs<F: Form, const N: usize>(
    kind: LowBitKind,
    rb: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Result<()> {
    let bb = kind.block_bytes();
    let mut form = F::new(kind);
    for (ri, row) in data.chunks_exact(rb).enumerate() {
        let mut acc = [_mm256_setzero_ps(); N];
        for (bi, blk) in row.chunks_exact(bb).enumerate() {
            form.load(blk)?;
            let c0 = bi * LOWBIT_BLOCK;
            // SECURITY: checked slices of every input (lengths were checked by the caller too) (CWE-125).
            let xb: [&[[f32; STEP]]; N] =
                std::array::from_fn(|i| xs[i][c0..c0 + LOWBIT_BLOCK].as_chunks::<STEP>().0);
            for s in 0..LOWBIT_BLOCK / STEP {
                let w = form.weights(s);
                for i in 0..N {
                    acc[i] = step(acc[i], w, load_x(&xb[i][s]));
                }
            }
        }
        for (o, a) in outs.iter_mut().zip(acc) {
            o[ri] = sum(a);
        }
    }
    Ok(())
}

/// Picks the compiled copy for the number of inputs, so all accumulators live in registers.
///
/// # Safety
/// AVX2 must be available.
#[target_feature(enable = "avx2")]
unsafe fn multi<F: Form>(
    kind: LowBitKind,
    rb: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Result<()> {
    const { assert!(MULTI_MAX == 8) };
    match xs.len() {
        1 => one_input::<F>(kind, rb, data, xs[0], outs[0]),
        2 => n_inputs::<F, 2>(kind, rb, data, xs, outs),
        3 => n_inputs::<F, 3>(kind, rb, data, xs, outs),
        4 => n_inputs::<F, 4>(kind, rb, data, xs, outs),
        5 => n_inputs::<F, 5>(kind, rb, data, xs, outs),
        6 => n_inputs::<F, 6>(kind, rb, data, xs, outs),
        7 => n_inputs::<F, 7>(kind, rb, data, xs, outs),
        8 => n_inputs::<F, 8>(kind, rb, data, xs, outs),
        // SECURITY: the caller already bounds the count; fail closed all the same (CWE-400).
        n => Err(RuntimeError::Format(format!(
            "low-bit multi matvec: {n} inputs"
        ))),
    }
}

/// Runs `$f::<Form>(...)` with the form of `$kind`.
macro_rules! with_form {
    ($kind:expr, $f:ident ( $($arg:expr),* )) => {
        match $kind {
            LowBitKind::Q2K => $f::<Q2k>($($arg),*),
            LowBitKind::Q3K => $f::<Q3k>($($arg),*),
            LowBitKind::Iq4Xs => $f::<Iq4xs>($($arg),*),
            LowBitKind::Iq1S | LowBitKind::Iq1M => $f::<Iq1>($($arg),*),
            LowBitKind::Iq2Xxs
            | LowBitKind::Iq2Xs
            | LowBitKind::Iq2S
            | LowBitKind::Iq3Xxs
            | LowBitKind::Iq3S => $f::<Iq23>($($arg),*),
        }
    };
}

/// AVX2 body of [`crate::lowbit::matvec_lowbit`].
///
/// # Errors
/// A block the form refuses (cannot happen after the caller's size checks).
///
/// # Safety
/// AVX2 must be available (checked at run time by the caller). `rb` is the byte length of a row, `data` holds
/// `out.len()` rows and `x` the matching columns; a mismatch panics on a checked slice or shortens the work, it never
/// reads outside the slices.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn matvec(
    kind: LowBitKind,
    rb: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<()> {
    with_form!(kind, one_input(kind, rb, data, x, out))
}

/// AVX2 body of [`crate::lowbit::matvec_lowbit_multi`].
///
/// # Errors
/// As [`matvec`], or more than [`MULTI_MAX`] inputs.
///
/// # Safety
/// As [`matvec`], for every input and output.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn matvec_multi(
    kind: LowBitKind,
    rb: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Result<()> {
    with_form!(kind, multi(kind, rb, data, xs, outs))
}
