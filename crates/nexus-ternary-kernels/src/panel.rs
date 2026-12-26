// =============================================================================
// @security NIST SP 800-218 PW.4, CWE-125, CWE-787, CWE-190, CWE-400, CWE-20.
// File: crates/nexus-ternary-kernels/src/panel.rs
// Purpose: BML-13 (docs/research/tpu-big-model-lessons.md). Matrix products for up to 8 inputs at once: the tokens of a
//          prompt block, a batch of requests or a draft window that all meet the same weight matrix. The kernels of
//          BSL-7 (`kquant.rs`) and RTM-6 (`fast_kernels.rs`) already decode a weight block only once for all inputs.
//          This file also lays the INPUTS out for the processor:
//          - They are copied once into a "panel": eight columns of input 0, the same eight of input 1, and so on. A
//            group of weights then meets all its inputs in consecutive, aligned memory instead of in eight places.
//          - A matrix is worked on in parts of at most 16 KB of panel and 32 rows, so the part stays in the
//            first-level cache (32 KB on many processors) while it is used 32 times.
//          - Scales, the fifth bits of Q5_K and the upper bits of Q6_K are unpacked with vector instructions.
//          In use with `NEXUS_PANEL_KERNELS=1` (default off until it is measured on the owner's PC).
// Exact bits: every output is made with the same multiplications and additions in the same order as in the one-input
//          kernel of its format (`matvec_q4_k`, `matvec_q5_k`, `matvec_q6_k`, `exact` Q8_0; no fused multiply-add),
//          so the results are bit-identical (tested). One addition per group is left out: the one-input kernels start
//          a group at +0.0 and add the first product, here the group starts with that product. This can only change
//          the sign of a zero, and that zero is then added to a row sum, which starts at +0.0 and never becomes
//          -0.0 (IEEE 754 round-to-nearest), so it cannot reach an output.
// Inputs:  untrusted tensor bytes (GGUF or `.nexus` file content) and f32 activations. Outputs: one f32 per row and
//          input.
// Trust boundaries: weight bytes come from model files; shapes come from their manifests.
// Security controls:
//   - CWE-125 / CWE-787 / CWE-190: a `Panel` can only be made from inputs of one checked length, and
//     `Panel::matvec` checks the exact byte length and every output with overflow-checked sizes before any unsafe
//     read. The unsafe kernels compute every address from these checked sizes; codes never choose an address.
//   - CWE-400: at most `PANEL_MAX` inputs; the panel is one copy of the inputs, freed after the product.
//   - CWE-20: the switch is matched against an allow-list; anything else keeps the default.
//   - NIST SP 800-218 PW.4: intrinsics only behind the run-time check of AVX2, FMA and F16C (`features_ok`).
// Dependencies: `std::arch` only.
//          `decode_blocks` (BML-14) unpacks whole K-quant blocks to floats with the same block readers. It is always
//          on: `quant.rs` in nexus-ollama uses it for every full decode of a Q4_K, Q5_K or Q6_K tensor.
// Remove: together with `panel_int16.rs`, which shares its formats, size checks and block headers: delete both files,
//          their lines in lib.rs, the `Int16` mode of `fast_kernels.rs`, and in nexus-runtime `input_panel.rs` with the
//          lines marked BML-13 in `engine.rs`. In `quant.rs`, `try_dequant_avx2` then answers `false` for the K-quants.
// =============================================================================

use crate::kquant::{Q4_K_BLOCK_BYTES, Q5_K_BLOCK_BYTES, Q6_K_BLOCK_BYTES, QK_K};
use crate::TernaryError;
use std::sync::OnceLock;

/// Most inputs of one panel (eight row sums, the weights of a group and its scale fill the 16 AVX2 registers).
pub const PANEL_MAX: usize = 8;

/// Floats per register.
const LANES: usize = 8;

/// Default size of a panel part in floats: 16 KB, half of a 32 KB first-level data cache.
const PART_FLOATS: usize = 4096;

/// Environment variable that turns the panel kernels on.
pub const ENV_PANEL_KERNELS: &str = "NEXUS_PANEL_KERNELS";

/// Weight formats with a panel kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelKind {
    /// Q4_K: 4-bit codes, a scale and a minimum per 32 weights.
    Q4K,
    /// Q5_K: 5-bit codes, a scale and a minimum per 32 weights.
    Q5K,
    /// Q6_K: 6-bit codes, a scale per 16 weights.
    Q6K,
    /// Q8_0 with the arithmetic of the `exact` kernels: 8-bit codes, a scale per 32 weights.
    Q8,
}

impl PanelKind {
    /// Every kind (tests and the kernel lab).
    pub const ALL: [PanelKind; 4] = [Self::Q4K, Self::Q5K, Self::Q6K, Self::Q8];

    /// Weights per block; the columns of a matrix must be a multiple of it.
    pub fn block_elems(self) -> usize {
        match self {
            Self::Q8 => 32,
            _ => QK_K,
        }
    }

    /// Bytes per block.
    pub fn block_bytes(self) -> usize {
        match self {
            Self::Q4K => Q4_K_BLOCK_BYTES,
            Self::Q5K => Q5_K_BLOCK_BYTES,
            Self::Q6K => Q6_K_BLOCK_BYTES,
            Self::Q8 => 34,
        }
    }

    /// Name for reports and errors.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Q4K => "Q4_K",
            Self::Q5K => "Q5_K",
            Self::Q6K => "Q6_K",
            Self::Q8 => "Q8_0",
        }
    }
}

/// Whether products use the panel kernels: `NEXUS_PANEL_KERNELS` = `1` / `on`. Off by default and for every other
/// value. Read once per process. The switch never changes a result, only the speed.
///
/// Security: allow-list parse; the value is never echoed (CWE-20, CWE-117).
pub fn panel_kernels_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var(ENV_PANEL_KERNELS).is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "on" | "true" | "yes"
            )
        })
    })
}

/// Sizes of the panels for `n` inputs: as few as possible, all nearly the same size. Nine inputs become 5 + 4, not
/// 8 + 1, because one input alone runs at half the speed.
pub fn panel_sizes(n: usize) -> impl Iterator<Item = usize> {
    let panels = n.div_ceil(PANEL_MAX);
    (0..panels).map(move |p| n / panels + usize::from(p < n % panels))
}

/// Checks the sizes of a product before the unsafe kernels of this file and of `panel_int16.rs` see them.
///
/// # Errors
/// Zero rows, a width that is not a whole number of blocks, a byte length that is not exactly `rows` rows of `cols`
/// weights, or outputs that are not one slice of `rows` floats per input.
///
/// # Security
/// Overflow-checked arithmetic and exact lengths (CWE-125, CWE-190, CWE-787).
pub(crate) fn check_product(
    kind: PanelKind,
    inputs: usize,
    rows: usize,
    cols: usize,
    data: &[u8],
    outs: &[&mut [f32]],
) -> Result<(), TernaryError> {
    if rows == 0 || cols == 0 {
        return Err(TernaryError::ZeroDimensions { rows, cols });
    }
    if !cols.is_multiple_of(kind.block_elems()) {
        return Err(TernaryError::CorruptData(format!(
            "{} needs rows of whole blocks of {} weights",
            kind.as_str(),
            kind.block_elems()
        )));
    }
    let expected = (cols / kind.block_elems())
        .checked_mul(kind.block_bytes())
        .and_then(|row| row.checked_mul(rows))
        .ok_or_else(|| {
            TernaryError::CorruptData(format!("{} total byte overflow", kind.as_str()))
        })?;
    // SECURITY: exact length, as the row shard planner computes it (CWE-125).
    if data.len() != expected {
        return Err(TernaryError::PackedBytesMismatch {
            expected,
            found: data.len(),
        });
    }
    if outs.len() != inputs {
        return Err(TernaryError::InputLengthMismatch {
            expected: inputs,
            found: outs.len(),
        });
    }
    if let Some(o) = outs.iter().find(|o| o.len() != rows) {
        return Err(TernaryError::InputLengthMismatch {
            expected: rows,
            found: o.len(),
        });
    }
    Ok(())
}

/// Decodes whole Q4_K, Q5_K or Q6_K blocks to floats with vector instructions: code times scale, minus the minimum
/// where the format has one. Bit for bit the numbers of `kquant::dequant_block_q4_k`, `_q5_k` and `_q6_k` (tested).
///
/// Returns `false`, with `out` untouched, when the lengths are not the same number of whole blocks, for
/// [`PanelKind::Q8`], and when the processor lacks AVX2, FMA or F16C. The caller then uses its own decoder.
///
/// # Security
/// Both lengths are checked against the block size before the unsafe body runs (CWE-125, CWE-787).
pub fn decode_blocks(kind: PanelKind, data: &[u8], out: &mut [f32]) -> bool {
    let blocks = out.len() / QK_K;
    if kind == PanelKind::Q8
        || !out.len().is_multiple_of(QK_K)
        || blocks.checked_mul(kind.block_bytes()) != Some(data.len())
        || !crate::fast_kernels::features_ok()
    {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `features_ok` found AVX2, FMA and F16C; both slices hold exactly `blocks` blocks (checked above).
    unsafe {
        avx2::decode_blocks(kind, data, out)
    };
    // `features_ok` is false on every other processor, so this line is only reached after the body above.
    cfg!(target_arch = "x86_64")
}

/// Eight floats at a 32-byte boundary, so no load of the kernels crosses a cache line.
#[derive(Debug, Clone, Copy)]
#[repr(C, align(32))]
struct Lane8([f32; LANES]);

/// 1 to [`PANEL_MAX`] inputs of equal length, laid out for the panel kernels. The layout fits every weight format.
///
/// Built once and then only read, so all threads of a product, and all matrices that meet the same inputs, share it.
///
/// # Security
/// The fields are private and only [`Panel::new`] fills them, so their lengths always match `cols` and `inputs`;
/// the unsafe kernels rely on that (CWE-125).
#[derive(Debug, Clone)]
pub struct Panel {
    inputs: usize,
    cols: usize,
    /// `lanes[k * inputs + i]` holds columns `8 k .. 8 k + 8` of input `i`.
    lanes: Vec<Lane8>,
    /// `sums[s].0[i]` is the sum of columns `32 s .. 32 s + 32` of input `i`, for formats that subtract a minimum.
    sums: Vec<Lane8>,
}

impl Panel {
    /// Lays `xs` out. `None` when there are no or more than [`PANEL_MAX`] inputs, when their lengths differ or are not
    /// a multiple of 32, or when the processor lacks AVX2, FMA or F16C. The caller then uses the kernels it used
    /// before; both give the same bits.
    pub fn new(xs: &[&[f32]]) -> Option<Self> {
        let inputs = xs.len();
        let cols = xs.first()?.len();
        // SECURITY: one checked length for every input; everything below and in the kernels follows from it (CWE-125).
        if inputs > PANEL_MAX
            || cols == 0
            || !cols.is_multiple_of(32)
            || xs.iter().any(|x| x.len() != cols)
            || !crate::fast_kernels::features_ok()
        {
            return None;
        }
        let mut lanes = vec![Lane8([0.0; LANES]); cols / LANES * inputs];
        for (i, x) in xs.iter().enumerate() {
            let columns = x.as_chunks::<LANES>().0;
            for (dst, c) in lanes.iter_mut().skip(i).step_by(inputs).zip(columns) {
                dst.0 = *c;
            }
        }
        let mut sums = vec![Lane8([0.0; LANES]); cols / 32];
        for (i, x) in xs.iter().enumerate() {
            // The same function as in the one-input kernels, so the minimum term has the same bits.
            for (dst, s) in sums.iter_mut().zip(crate::kquant::xsums32(x)) {
                dst.0[i] = s;
            }
        }
        Some(Self {
            inputs,
            cols,
            lanes,
            sums,
        })
    }

    /// Number of inputs.
    pub fn inputs(&self) -> usize {
        self.inputs
    }

    /// `outs[i] = W x_i` for every input `i` of the panel and `rows` rows of a matrix in the format `kind`.
    ///
    /// # Parameters
    /// - `rows`: rows in `data`; at least 1.
    /// - `data`: exactly `rows` rows of format `kind`, as wide as the inputs.
    /// - `outs`: one slice of `rows` floats per input, in input order.
    ///
    /// # Errors
    /// Zero rows, a width that is not a whole number of blocks, a byte length that is not exactly `rows` rows, or
    /// outputs that do not match.
    ///
    /// # Security
    /// All sizes are checked with overflow-checked arithmetic before the unsafe kernels start (CWE-125, CWE-190,
    /// CWE-787).
    pub fn matvec(
        &self,
        kind: PanelKind,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
    ) -> Result<(), TernaryError> {
        self.matvec_with_part(kind, rows, data, outs, PART_FLOATS)
    }

    /// [`Panel::matvec`] with an explicit part size in floats, for the kernel lab. The part size never changes a
    /// result.
    #[doc(hidden)]
    pub fn matvec_with_part(
        &self,
        kind: PanelKind,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_floats: usize,
    ) -> Result<(), TernaryError> {
        check_product(kind, self.inputs, rows, self.cols, data, outs)?;
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: a `Panel` exists only when `features_ok` found AVX2, FMA and F16C; its lengths follow from
            // `new`; `data` and `outs` were checked just above.
            unsafe { avx2::matvec(self, kind, rows, data, outs, part_floats) };
            Ok(())
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            // `new` never returns a panel here; fail closed all the same.
            let _ = (part_floats, &self.lanes, &self.sums);
            Err(TernaryError::InvalidBackend("panel".into()))
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) mod avx2 {
    //! AVX2 bodies of [`Panel::matvec`].
    //!
    //! # Safety
    //! Every function needs AVX2, FMA and F16C. FMA is only listed so that `hsum8` can be inlined; no fused
    //! multiply-add is used, because it would round differently from the one-input kernels. Pointers are formed from
    //! `rows`, `cols` and `inputs`, which [`Panel::new`] and [`Panel::matvec_with_part`] checked against the lengths
    //! of the panel and of the weight bytes (CWE-125).

    use super::{Lane8, Panel, PanelKind, LANES};
    use crate::fast_kernels::hsum8;
    use crate::kquant::{reduce_lanes, Q4_K_BLOCK_BYTES, Q5_K_BLOCK_BYTES, Q6_K_BLOCK_BYTES, QK_K};
    use std::arch::x86_64::*;

    /// Rows worked on together. A panel part is read once per row, so it earns its place in the first-level cache.
    const ROWS: usize = 32;

    /// One K-quant block unpacked: the codes in weight order, a scale per group and a minimum per 32 weights.
    #[repr(C, align(32))]
    struct Block {
        codes: [i8; QK_K],
        scale: [f32; 16],
        min: [f32; 8],
    }

    /// How a K-quant block unpacks.
    trait Format {
        /// Bytes per block.
        const BYTES: usize;
        /// Registers of eight weights that share a scale: 4 (Q4_K, Q5_K) or 2 (Q6_K).
        const GROUP: usize;
        /// Whether `Block::min` is used.
        const MIN: bool;

        /// Unpacks the block at `blk`.
        ///
        /// # Safety
        /// AVX2 and F16C must be available and `blk` must point to [`Format::BYTES`] readable bytes.
        unsafe fn unpack(blk: *const u8, b: &mut Block);
    }

    /// Reads a little-endian `u32`.
    ///
    /// # Safety
    /// `p` must point to four readable bytes.
    #[inline(always)]
    pub(crate) unsafe fn word(p: *const u8) -> u32 {
        u32::from_le_bytes(*(p as *const [u8; 4]))
    }

    /// Scale codes and minimum codes of a Q4_K or Q5_K block, one byte each, group 0 first. The first 16 bytes of both
    /// formats have the same layout: two half floats `d` and `dmin`, then eight 6-bit scale codes and eight 6-bit
    /// minimum codes. Codes 0 to 3 sit in the low six bits of their bytes; the upper two bits of those bytes and one
    /// nibble each make up codes 4 to 7 (ggml `get_scale_min_k4`). Here the four codes of a word are moved together.
    ///
    /// # Safety
    /// `blk` must point to 16 readable bytes.
    #[inline(always)]
    pub(crate) unsafe fn scale_and_min_codes(blk: *const u8) -> (u64, u64) {
        let (scales, mins, nibbles) = (word(blk.add(4)), word(blk.add(8)), word(blk.add(12)));
        let first = |w: u32| w & 0x3f3f_3f3f;
        let upper = |w: u32| (w >> 2) & 0x3030_3030;
        let s =
            u64::from(first(scales)) | (u64::from((nibbles & 0x0f0f_0f0f) | upper(scales)) << 32);
        let m = u64::from(first(mins))
            | (u64::from(((nibbles >> 4) & 0x0f0f_0f0f) | upper(mins)) << 32);
        (s, m)
    }

    /// Scales and minimums of a Q4_K or Q5_K block ([`scale_and_min_codes`]) as floats.
    ///
    /// # Safety
    /// AVX2 and F16C must be available and `blk` must point to 16 readable bytes.
    #[inline]
    #[target_feature(enable = "avx2,f16c")]
    unsafe fn header(blk: *const u8, b: &mut Block) {
        let (s, m) = scale_and_min_codes(blk);
        // Half to single precision is exact, so this is `ops::f16_to_f32` for every finite scale (tested there).
        let d = _mm_cvtph_ps(_mm_cvtsi32_si128(word(blk) as i32));
        let times = |factor: __m256, codes: u64| {
            let c = _mm256_cvtepu8_epi32(_mm_cvtsi64_si128(codes as i64));
            _mm256_mul_ps(factor, _mm256_cvtepi32_ps(c))
        };
        _mm256_storeu_ps(b.scale.as_mut_ptr(), times(_mm256_broadcastss_ps(d), s));
        _mm256_storeu_ps(
            b.min.as_mut_ptr(),
            times(_mm256_broadcastss_ps(_mm_movehdup_ps(d)), m),
        );
    }

    /// Stores 32 codes at `at` (a multiple of 32 below 256).
    ///
    /// # Safety
    /// AVX2 must be available.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn put(b: &mut Block, at: usize, codes: __m256i) {
        debug_assert!(at + 32 <= QK_K);
        // SAFETY: `codes` starts at a 32-byte boundary (`repr(align(32))`, first field) and holds 256 bytes.
        _mm256_store_si256(b.codes.as_mut_ptr().add(at) as *mut __m256i, codes);
    }

    /// Q4_K: header, then four groups of 32 bytes; the low nibbles are the first 32 weights of a group of 64.
    struct Q4k;

    impl Format for Q4k {
        const BYTES: usize = Q4_K_BLOCK_BYTES;
        const GROUP: usize = 4;
        const MIN: bool = true;

        #[inline]
        #[target_feature(enable = "avx2,f16c")]
        unsafe fn unpack(blk: *const u8, b: &mut Block) {
            header(blk, b);
            let nibble = _mm256_set1_epi8(0x0f);
            for j in 0..4 {
                // SAFETY: bytes 16 + 32 j .. 48 + 32 j, at most 144.
                let v = _mm256_loadu_si256(blk.add(16 + 32 * j) as *const __m256i);
                put(b, 64 * j, _mm256_and_si256(v, nibble));
                put(
                    b,
                    64 * j + 32,
                    _mm256_and_si256(_mm256_srli_epi16::<4>(v), nibble),
                );
            }
        }
    }

    /// Q5_K: as Q4_K with 32 bytes of fifth bits before the nibbles. Bits `2 j` and `2 j + 1` of byte `l` belong to
    /// weights `64 j + l` and `64 j + 32 + l`.
    struct Q5k;

    impl Format for Q5k {
        const BYTES: usize = Q5_K_BLOCK_BYTES;
        const GROUP: usize = 4;
        const MIN: bool = true;

        #[inline]
        #[target_feature(enable = "avx2,f16c")]
        unsafe fn unpack(blk: *const u8, b: &mut Block) {
            header(blk, b);
            let (nibble, fifth) = (_mm256_set1_epi8(0x0f), _mm256_set1_epi8(0x10));
            // SAFETY: bytes 16..48 of the 176.
            let mut bits = _mm256_loadu_si256(blk.add(16) as *const __m256i);
            for j in 0..4 {
                // SAFETY: bytes 48 + 32 j .. 80 + 32 j, at most 176.
                let v = _mm256_loadu_si256(blk.add(48 + 32 * j) as *const __m256i);
                // Bits 0 and 1 of every byte move to bit 4; the mask drops what a 16-bit shift carries across bytes.
                let lo = _mm256_and_si256(_mm256_slli_epi16::<4>(bits), fifth);
                let hi = _mm256_and_si256(_mm256_slli_epi16::<3>(bits), fifth);
                put(b, 64 * j, _mm256_or_si256(_mm256_and_si256(v, nibble), lo));
                put(
                    b,
                    64 * j + 32,
                    _mm256_or_si256(_mm256_and_si256(_mm256_srli_epi16::<4>(v), nibble), hi),
                );
                bits = _mm256_srli_epi16::<2>(bits);
            }
        }
    }

    /// Q6_K: two halves of 128 weights, each with 64 bytes of low nibbles and 32 bytes of upper bit pairs; then
    /// sixteen signed scale codes and the half float `d`.
    struct Q6k;

    impl Format for Q6k {
        const BYTES: usize = Q6_K_BLOCK_BYTES;
        const GROUP: usize = 2;
        const MIN: bool = false;

        #[inline]
        #[target_feature(enable = "avx2,f16c")]
        unsafe fn unpack(blk: *const u8, b: &mut Block) {
            let (nibble, pair) = (_mm256_set1_epi8(0x0f), _mm256_set1_epi8(0x30));
            let offset = _mm256_set1_epi8(32);
            for half in 0..2 {
                // SAFETY: low nibbles in bytes 0..128 (64 per half), bit pairs in 128..192 (32 per half).
                let a = _mm256_loadu_si256(blk.add(64 * half) as *const __m256i);
                let c = _mm256_loadu_si256(blk.add(64 * half + 32) as *const __m256i);
                let h = _mm256_loadu_si256(blk.add(128 + 32 * half) as *const __m256i);
                let high = |v: __m256i| _mm256_and_si256(_mm256_srli_epi16::<4>(v), nibble);
                // Bit pairs 0 to 3 of a byte belong to weights l, l + 32, l + 64 and l + 96.
                let quarters = [
                    (_mm256_and_si256(a, nibble), _mm256_slli_epi16::<4>(h)),
                    (_mm256_and_si256(c, nibble), _mm256_slli_epi16::<2>(h)),
                    (high(a), h),
                    (high(c), _mm256_srli_epi16::<2>(h)),
                ];
                for (q, (low, up)) in quarters.into_iter().enumerate() {
                    let code = _mm256_or_si256(low, _mm256_and_si256(up, pair));
                    put(b, 128 * half + 32 * q, _mm256_sub_epi8(code, offset));
                }
            }
            // SAFETY: sixteen scale codes in bytes 192..208, `d` in 208..210.
            let codes = _mm_loadu_si128(blk.add(192) as *const __m128i);
            let bits = u16::from_le_bytes(*(blk.add(208) as *const [u8; 2]));
            let d = _mm256_broadcastss_ps(_mm_cvtph_ps(_mm_cvtsi32_si128(i32::from(bits))));
            let times = |c: __m128i| _mm256_mul_ps(d, _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(c)));
            _mm256_storeu_ps(b.scale.as_mut_ptr(), times(codes));
            _mm256_storeu_ps(
                b.scale.as_mut_ptr().add(8),
                times(_mm_unpackhi_epi64(codes, codes)),
            );
        }
    }

    /// Eight signed codes as floats.
    ///
    /// # Safety
    /// AVX2 must be available and `p` must point to eight readable bytes.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn codes8(p: *const i8) -> __m256 {
        _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_loadl_epi64(p as *const __m128i)))
    }

    /// The body of [`super::decode_blocks`] for one format.
    ///
    /// # Safety
    /// As the module; `G` must be `F::GROUP` and both slices must hold the same number of whole blocks.
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn decode<F: Format, const G: usize>(data: &[u8], out: &mut [f32]) {
        debug_assert!(G == F::GROUP);
        let mut b = Block {
            codes: [0; QK_K],
            scale: [0.0; 16],
            min: [0.0; 8],
        };
        for (blk, y) in data
            .chunks_exact(F::BYTES)
            .zip(out.as_chunks_mut::<QK_K>().0)
        {
            F::unpack(blk.as_ptr(), &mut b);
            for g in 0..QK_K / LANES / G {
                let scale = _mm256_set1_ps(b.scale[g]);
                let min = _mm256_set1_ps(b.min[g & 7]);
                for k in g * G..(g + 1) * G {
                    // SAFETY: registers 0 to 31 of a block of 256 codes and 256 floats.
                    let v = _mm256_mul_ps(codes8(b.codes.as_ptr().add(k * LANES)), scale);
                    let v = if F::MIN { _mm256_sub_ps(v, min) } else { v };
                    _mm256_storeu_ps(y.as_mut_ptr().add(k * LANES), v);
                }
            }
        }
    }

    /// The body of [`super::decode_blocks`].
    ///
    /// # Safety
    /// AVX2, FMA and F16C must be available and both slices must hold the same number of whole blocks of `kind`.
    pub(super) unsafe fn decode_blocks(kind: PanelKind, data: &[u8], out: &mut [f32]) {
        match kind {
            PanelKind::Q4K => decode::<Q4k, 4>(data, out),
            PanelKind::Q5K => decode::<Q5k, 4>(data, out),
            PanelKind::Q6K => decode::<Q6k, 2>(data, out),
            PanelKind::Q8 => {}
        }
    }

    /// `q[0] x[0] + q[1] x[1] + ...` over the registers of one group, for one input. Consecutive registers of an input
    /// are `stride` apart. Multiply, then add, in weight order, as in the one-input kernels.
    ///
    /// # Safety
    /// AVX2 must be available and `x`, `x + stride`, ... (`G` of them) must lie in the panel.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn group<const G: usize>(q: &[__m256; G], x: *const Lane8, stride: usize) -> __m256 {
        let load = |k: usize| _mm256_load_ps((*x.add(k * stride)).0.as_ptr());
        let mut l = _mm256_mul_ps(q[0], load(0));
        for (k, qk) in q.iter().enumerate().skip(1) {
            l = _mm256_add_ps(l, _mm256_mul_ps(*qk, load(k)));
        }
        l
    }

    /// The K-quant kernel: `N` inputs, every block unpacked once.
    ///
    /// # Safety
    /// As the module; `G` must be `F::GROUP` and `N` the number of inputs of `p`.
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn k_rows<F: Format, const G: usize, const N: usize>(
        p: &Panel,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_floats: usize,
    ) {
        debug_assert!(G == F::GROUP && N == p.inputs);
        let blocks = p.cols / QK_K;
        let row_bytes = blocks * F::BYTES;
        let part = (part_floats / (QK_K * N)).max(1);
        let zero = _mm256_setzero_ps();
        // Row sums and minimum terms wait here while the next columns of the other rows are worked on.
        let mut sums = [[zero; N]; ROWS];
        let mut mins = [zero; ROWS];
        let mut b = Block {
            codes: [0; QK_K],
            scale: [0.0; 16],
            min: [0.0; 8],
        };
        for row0 in (0..rows).step_by(ROWS) {
            let here = ROWS.min(rows - row0);
            sums[..here].fill([zero; N]);
            mins[..here].fill(zero);
            for block0 in (0..blocks).step_by(part) {
                let block1 = (block0 + part).min(blocks);
                for ri in 0..here {
                    // SAFETY: row `row0 + ri < rows`; `data` holds exactly `rows * row_bytes` bytes.
                    let row = data.as_ptr().add((row0 + ri) * row_bytes);
                    let mut r = sums[ri];
                    let mut m = mins[ri];
                    for bi in block0..block1 {
                        F::unpack(row.add(bi * F::BYTES), &mut b);
                        // SAFETY: the panel holds `cols / 8 * N` registers; block `bi` covers 32 N of them.
                        let x = p.lanes.as_ptr().add(bi * (QK_K / LANES) * N);
                        for g in 0..QK_K / LANES / G {
                            let q: [__m256; G] = std::array::from_fn(|k| {
                                codes8(b.codes.as_ptr().add((g * G + k) * LANES))
                            });
                            let scale = _mm256_set1_ps(b.scale[g]);
                            for (i, sum) in r.iter_mut().enumerate() {
                                let l = group(&q, x.add(g * G * N + i), N);
                                *sum = _mm256_add_ps(*sum, _mm256_mul_ps(scale, l));
                            }
                            if F::MIN {
                                // The minimum terms of all inputs share one register, one lane per input.
                                // SAFETY: `sums` holds `cols / 32` registers.
                                let s =
                                    _mm256_load_ps((*p.sums.as_ptr().add(bi * 8 + g)).0.as_ptr());
                                m = _mm256_add_ps(
                                    m,
                                    _mm256_mul_ps(_mm256_set1_ps(b.min[g & 7]), s),
                                );
                            }
                        }
                    }
                    sums[ri] = r;
                    mins[ri] = m;
                }
            }
            for ri in 0..here {
                let mut min = [0.0f32; LANES];
                _mm256_storeu_ps(min.as_mut_ptr(), mins[ri]);
                for (i, o) in outs.iter_mut().enumerate().take(N) {
                    let mut lanes = [0.0f32; LANES];
                    _mm256_storeu_ps(lanes.as_mut_ptr(), sums[ri][i]);
                    let sum = reduce_lanes(&lanes);
                    o[row0 + ri] = if F::MIN { sum - min[i] } else { sum };
                }
            }
        }
    }

    /// The Q8_0 kernel. The one-input `exact` kernel sums the eight lanes of every block before it applies the scale;
    /// `hsum8` does that for all inputs at once, in the same order of additions.
    ///
    /// # Safety
    /// As the module; `N` must be the number of inputs of `p`.
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn q8_rows<const N: usize>(
        p: &Panel,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_floats: usize,
    ) {
        debug_assert!(N == p.inputs);
        const BYTES: usize = 34;
        let blocks = p.cols / 32;
        let row_bytes = blocks * BYTES;
        let part = (part_floats / (32 * N)).max(1);
        let zero = _mm256_setzero_ps();
        // One register per row: lane `i` is the sum of input `i`.
        let mut sums = [zero; ROWS];
        for row0 in (0..rows).step_by(ROWS) {
            let here = ROWS.min(rows - row0);
            sums[..here].fill(zero);
            for block0 in (0..blocks).step_by(part) {
                let block1 = (block0 + part).min(blocks);
                for (ri, sum) in sums[..here].iter_mut().enumerate() {
                    // SAFETY: row `row0 + ri < rows`; `data` holds exactly `rows * row_bytes` bytes.
                    let row = data.as_ptr().add((row0 + ri) * row_bytes);
                    let mut acc = *sum;
                    for bi in block0..block1 {
                        let blk = row.add(bi * BYTES);
                        let bits = u16::from_le_bytes(*(blk as *const [u8; 2]));
                        let d =
                            _mm256_broadcastss_ps(_mm_cvtph_ps(_mm_cvtsi32_si128(i32::from(bits))));
                        // SAFETY: 32 codes in bytes 2..34 of the block.
                        let q: [__m256; 4] =
                            std::array::from_fn(|k| codes8(blk.add(2 + 8 * k) as *const i8));
                        // SAFETY: the panel holds `cols / 8 * N` registers; block `bi` covers 4 N of them.
                        let x = p.lanes.as_ptr().add(bi * 4 * N);
                        let mut v = [zero; 8];
                        for (i, vi) in v.iter_mut().enumerate().take(N) {
                            *vi = group(&q, x.add(i), N);
                        }
                        acc = _mm256_add_ps(acc, _mm256_mul_ps(hsum8(&v), d));
                    }
                    *sum = acc;
                }
            }
            for (ri, sum) in sums[..here].iter().enumerate() {
                let mut lanes = [0.0f32; LANES];
                _mm256_storeu_ps(lanes.as_mut_ptr(), *sum);
                for (o, v) in outs.iter_mut().zip(&lanes[..N]) {
                    o[row0 + ri] = *v;
                }
            }
        }
    }

    /// Picks the compiled copy for the format and the number of inputs, so that all sums live in registers.
    ///
    /// # Safety
    /// AVX2, FMA and F16C must be available; `data` must hold exactly `rows` rows and `outs` one slice of `rows` floats
    /// per input of `p`.
    pub(super) unsafe fn matvec(
        p: &Panel,
        kind: PanelKind,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_floats: usize,
    ) {
        macro_rules! by_inputs {
            ($name:ident $(, $t:tt)*) => {
                match p.inputs {
                    1 => $name::<$($t,)* 1>(p, rows, data, outs, part_floats),
                    2 => $name::<$($t,)* 2>(p, rows, data, outs, part_floats),
                    3 => $name::<$($t,)* 3>(p, rows, data, outs, part_floats),
                    4 => $name::<$($t,)* 4>(p, rows, data, outs, part_floats),
                    5 => $name::<$($t,)* 5>(p, rows, data, outs, part_floats),
                    6 => $name::<$($t,)* 6>(p, rows, data, outs, part_floats),
                    7 => $name::<$($t,)* 7>(p, rows, data, outs, part_floats),
                    8 => $name::<$($t,)* 8>(p, rows, data, outs, part_floats),
                    // SECURITY: `Panel::new` allows 1 to 8 only; a wrong count must never pass silently (CWE-697).
                    n => unreachable!("a panel of {n} inputs"),
                }
            };
        }
        match kind {
            PanelKind::Q4K => by_inputs!(k_rows, Q4k, 4),
            PanelKind::Q5K => by_inputs!(k_rows, Q5k, 4),
            PanelKind::Q6K => by_inputs!(k_rows, Q6k, 2),
            PanelKind::Q8 => by_inputs!(q8_rows),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fast_kernels::{features_ok, q8_with_mode, CpuKernelMode};
    use crate::kquant::{matvec_q4_k, matvec_q5_k, matvec_q6_k};

    /// Deterministic random bits (xorshift).
    struct Bits(u64);

    impl Bits {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// Offsets of the half floats in a block of `kind`.
    fn halves(kind: PanelKind) -> &'static [usize] {
        match kind {
            PanelKind::Q4K | PanelKind::Q5K => &[0, 2],
            PanelKind::Q6K => &[208],
            PanelKind::Q8 => &[0],
        }
    }

    /// Random weights: every code and scale pattern, half floats of moderate size and both signs.
    fn weights(kind: PanelKind, rows: usize, cols: usize, r: &mut Bits) -> Vec<u8> {
        let mut data: Vec<u8> = (0..rows * cols / kind.block_elems() * kind.block_bytes())
            .map(|_| (r.next() >> 24) as u8)
            .collect();
        for blk in data.chunks_exact_mut(kind.block_bytes()) {
            for &at in halves(kind) {
                blk[at + 1] = (blk[at + 1] & 0x83) | 0x20;
            }
        }
        data
    }

    fn input(cols: usize, r: &mut Bits) -> Vec<f32> {
        (0..cols)
            .map(|_| (r.next() % 20_011) as f32 / 1000.0 - 10.0)
            .collect()
    }

    /// The one-input kernel whose bits a panel must reproduce.
    fn one(kind: PanelKind, rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Vec<f32> {
        let mut out = vec![0.0f32; rows];
        match kind {
            PanelKind::Q4K => matvec_q4_k(rows, cols, data, x, &mut out).unwrap(),
            PanelKind::Q5K => matvec_q5_k(rows, cols, data, x, &mut out).unwrap(),
            PanelKind::Q6K => matvec_q6_k(rows, cols, data, x, &mut out).unwrap(),
            PanelKind::Q8 => q8_with_mode(CpuKernelMode::Exact, rows, cols, data, x, &mut out)
                .expect("features were checked")
                .unwrap(),
        }
        out
    }

    #[test]
    fn decoded_blocks_equal_the_scalar_decoders_bit_for_bit() {
        use crate::kquant::{dequant_block_q4_k, dequant_block_q5_k, dequant_block_q6_k};
        let mut r = Bits(0x0dec_0de5);
        for kind in [PanelKind::Q4K, PanelKind::Q5K, PanelKind::Q6K] {
            let data = weights(kind, 40, QK_K, &mut r);
            let mut want = vec![0.0f32; 40 * QK_K];
            for (b, y) in data
                .chunks_exact(kind.block_bytes())
                .zip(want.as_chunks_mut::<QK_K>().0)
            {
                match kind {
                    PanelKind::Q4K => dequant_block_q4_k(b.try_into().unwrap(), y),
                    PanelKind::Q5K => dequant_block_q5_k(b.try_into().unwrap(), y),
                    _ => dequant_block_q6_k(b.try_into().unwrap(), y),
                }
            }
            let mut got = vec![f32::MAX; want.len()];
            assert_eq!(decode_blocks(kind, &data, &mut got), features_ok());
            if features_ok() {
                for (i, (g, w)) in got.iter().zip(&want).enumerate() {
                    assert_eq!(g.to_bits(), w.to_bits(), "{} weight {i}", kind.as_str());
                }
            }
            // SECURITY: lengths that do not belong together are refused and nothing is written (CWE-125, CWE-787).
            let mut small = vec![7.0f32; QK_K];
            assert!(!decode_blocks(kind, &data, &mut small));
            assert!(!decode_blocks(kind, &data[1..], &mut got));
            assert!(!decode_blocks(kind, &data, &mut got[1..]));
            assert!(small.iter().all(|v| *v == 7.0));
        }
        assert!(!decode_blocks(
            PanelKind::Q8,
            &[0; 34 * 8],
            &mut [0.0; QK_K]
        ));
    }

    /// Runs the panel kernel and compares every output with the one-input kernel, bit for bit.
    fn check(kind: PanelKind, rows: usize, cols: usize, data: &[u8], xs: &[Vec<f32>], part: usize) {
        let refs: Vec<&[f32]> = xs.iter().map(Vec::as_slice).collect();
        let panel = Panel::new(&refs).expect("1 to 8 inputs of a fitting length");
        assert_eq!(panel.inputs(), xs.len());
        // Outputs start as garbage: a row that is not written must not look right by chance.
        let mut outs = vec![vec![f32::MAX; rows]; xs.len()];
        let mut slices: Vec<&mut [f32]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
        panel
            .matvec_with_part(kind, rows, data, &mut slices, part)
            .unwrap();
        for (i, (x, got)) in xs.iter().zip(&outs).enumerate() {
            for (row, (g, w)) in got.iter().zip(one(kind, rows, cols, data, x)).enumerate() {
                assert!(
                    g.to_bits() == w.to_bits() || (g.is_nan() && w.is_nan()),
                    "{} {rows} x {cols}, {} inputs, part {part}: input {i}, row {row}: {g:e} is not {w:e}",
                    kind.as_str(),
                    xs.len()
                );
            }
        }
    }

    /// Every format, every number of inputs, matrices smaller and larger than one part and one group of rows.
    #[test]
    fn panels_give_the_bits_of_the_one_input_kernels() {
        if !features_ok() {
            return; // no AVX2, FMA and F16C: there is no panel kernel to compare
        }
        let mut r = Bits(0x9E37_79B9_7F4A_7C15);
        for kind in PanelKind::ALL {
            for (rows, cols) in [(1, 256), (31, 512), (32, 768), (33, 1024), (70, 2304)] {
                let data = weights(kind, rows, cols, &mut r);
                for n in 1..=PANEL_MAX {
                    let xs: Vec<Vec<f32>> = (0..n).map(|_| input(cols, &mut r)).collect();
                    // The part size (tiny, the default, never reached) may not change a bit.
                    for part in [1, PART_FLOATS, usize::MAX] {
                        check(kind, rows, cols, &data, &xs, part);
                    }
                }
            }
        }
        // Q8_0 has blocks of 32 weights, so its widths need not be multiples of 256.
        for cols in [32, 96, 416] {
            let data = weights(PanelKind::Q8, 40, cols, &mut r);
            let xs: Vec<Vec<f32>> = (0..5).map(|_| input(cols, &mut r)).collect();
            check(PanelKind::Q8, 40, cols, &data, &xs, PART_FLOATS);
        }
    }

    /// Zeros of both signs, infinities, NaN, subnormal and huge values, and scales of zero and infinity: the left-out
    /// first addition and the hardware half-float conversion must not show in any output.
    #[test]
    fn special_values_give_the_same_bits() {
        if !features_ok() {
            return;
        }
        let mut r = Bits(0x0123_4567_89AB_CDEF);
        let specials = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            f32::MIN_POSITIVE / 8.0,
            -f32::MIN_POSITIVE / 8.0,
            1e30,
            -1e30,
        ];
        let wild = [f32::INFINITY, f32::NEG_INFINITY, f32::NAN, f32::MAX];
        let (rows, cols) = (35, 512);
        for kind in PanelKind::ALL {
            let mut data = weights(kind, rows, cols, &mut r);
            // Zero, negative zero, the smallest subnormal, the largest value and infinity as half floats.
            for (b, blk) in data.chunks_exact_mut(kind.block_bytes()).enumerate() {
                if b % 3 == 0 {
                    for &at in halves(kind) {
                        let h =
                            [0x0000u16, 0x8000, 0x0001, 0x7bff, 0x7c00][(r.next() % 5) as usize];
                        blk[at..at + 2].copy_from_slice(&h.to_le_bytes());
                    }
                }
            }
            for n in [1, 2, 5, 8] {
                let xs: Vec<Vec<f32>> = (0..n)
                    .map(|i| {
                        (0..cols)
                            .map(|c| {
                                // Input 0 is negative zero everywhere: every product is a zero.
                                if i == 0 {
                                    -0.0
                                } else if i == 1 && c % 97 == 0 {
                                    wild[(r.next() % 4) as usize]
                                } else {
                                    specials[(r.next() % 8) as usize]
                                }
                            })
                            .collect()
                    })
                    .collect();
                check(kind, rows, cols, &data, &xs, PART_FLOATS);
            }
        }
    }

    /// SECURITY: wrong sizes are refused before anything is read or written (CWE-125, CWE-787).
    #[test]
    fn wrong_sizes_are_refused() {
        let (rows, cols) = (4, 512);
        let mut r = Bits(77);
        for kind in PanelKind::ALL {
            let data = weights(kind, rows, cols, &mut r);
            let x = input(cols, &mut r);
            // Inputs: none, too many, different lengths, a length that is no multiple of 32, empty.
            assert!(Panel::new(&[]).is_none());
            assert!(Panel::new(&[x.as_slice(); 9]).is_none());
            assert!(Panel::new(&[&x, &x[1..]]).is_none());
            assert!(Panel::new(&[&x[..24], &x[..24]]).is_none());
            assert!(Panel::new(&[&x[..0], &x[..0]]).is_none());
            let Some(p) = Panel::new(&[&x, &x]) else {
                assert!(!features_ok());
                continue;
            };
            let run = |rows: usize, data: &[u8], lens: &[usize]| {
                let mut own: Vec<Vec<f32>> = lens.iter().map(|&l| vec![0.0; l]).collect();
                let mut outs: Vec<&mut [f32]> = own.iter_mut().map(Vec::as_mut_slice).collect();
                p.matvec(kind, rows, data, &mut outs)
            };
            assert!(run(rows, &data, &[rows, rows]).is_ok());
            // Weights: short, long, no rows, more rows than fit in the address space.
            assert!(run(rows, &data[1..], &[rows, rows]).is_err());
            assert!(run(rows - 1, &data, &[rows - 1, rows - 1]).is_err());
            assert!(run(0, &[], &[0, 0]).is_err());
            assert!(run(usize::MAX, &data, &[rows, rows]).is_err());
            // Outputs: one missing, one too many, one short, one long.
            assert!(run(rows, &data, &[rows]).is_err());
            assert!(run(rows, &data, &[rows, rows, rows]).is_err());
            assert!(run(rows, &data, &[rows, rows - 1]).is_err());
            assert!(run(rows, &data, &[rows, rows + 1]).is_err());
        }
        // Inputs of 32 columns fit Q8_0 but no K-quant, whose blocks are 256 wide.
        if let Some(p) = Panel::new(&[&[1.0f32; 32]]) {
            let mut out = [0.0f32];
            assert!(p
                .matvec(PanelKind::Q8, 1, &[0; 34], &mut [&mut out])
                .is_ok());
            assert!(p
                .matvec(PanelKind::Q4K, 1, &[0; 144], &mut [&mut out])
                .is_err());
        }
    }

    /// The panels of a batch cover every input, none is larger than allowed and none is left with a single input.
    #[test]
    fn panel_sizes_are_even_and_cover_every_input() {
        assert_eq!(panel_sizes(0).count(), 0);
        for n in 1..=300 {
            let sizes: Vec<usize> = panel_sizes(n).collect();
            assert_eq!(sizes.iter().sum::<usize>(), n);
            assert_eq!(sizes.len(), n.div_ceil(PANEL_MAX));
            let (min, max) = (sizes.iter().min().unwrap(), sizes.iter().max().unwrap());
            assert!(*max <= PANEL_MAX && max - min <= 1, "{n}: {sizes:?}");
            assert!(n == 1 || *min >= 2, "{n}: {sizes:?}");
        }
    }
}
