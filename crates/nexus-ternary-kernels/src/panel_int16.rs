// =============================================================================
// @security NIST SP 800-218 PW.4, CWE-125, CWE-787, CWE-190, CWE-20, CWE-754, CWE-400.
// File: crates/nexus-ternary-kernels/src/panel_int16.rs
// Purpose: BML-13 (docs/research/tpu-big-model-lessons.md). Matrix products with whole-number arithmetic for 1 to 8
//          inputs and Q4_K, Q5_K, Q6_K or Q8_0 weights. In use with `NEXUS_CPU_KERNELS=int16` (opt-in).
//          The other kernels turn every weight code into a float before they multiply. Here the codes stay whole
//          numbers and the inputs become 16-bit numbers. One instruction (`vpmaddwd`) then does 16 multiplications and
//          8 additions, where a float instruction does 8 multiplications. Inputs are laid out as in `panel.rs`: the
//          columns that meet a group of weights lie next to each other for all inputs.
// How exact: within every 256 columns an input is rounded to multiples of one step, the power of two that makes the
//          largest value fit 16 bits. A value is off by at most half a step, which is at most 1/32,768 of the largest
//          one. For comparison: half precision rounds every value by up to 1/2,048, bf16 by up to 1/256, and the
//          `int8` mode of `fast_kernels.rs` by 1/254 of the largest value. Everything after that rounding is exact
//          whole-number arithmetic up to one float addition per block. In the kernel lab the products differ from the
//          `exact` ones by about 0.003 % (root mean square).
//          The result of an input does not depend on the number of inputs, on the rows a thread gets or on the part
//          size: same bits (tested). A power of two as the step keeps values that need few bits exact, for example
//          the whole numbers of the mount self-test (`mount_probe.rs`).
// Inputs:  untrusted tensor bytes (GGUF or `.nexus` file content) and f32 activations. Outputs: one f32 per row and
//          input.
// Trust boundaries: weight bytes come from model files; shapes come from their manifests.
// Security controls:
//   - CWE-125 / CWE-787: a panel can only be made from inputs of one checked length, and every product checks the
//     exact byte length and all outputs (`panel::check_product`) before any unsafe read. Codes never choose an address.
//   - CWE-190: no sum can leave 32 bits, whatever the file holds; the bounds are at `Format::SPLIT` and are tested
//     with the largest codes and inputs.
//   - CWE-20 / CWE-754: an input with an infinite or NaN value gives NaN outputs, as a float product would, and never a
//     harmless looking number.
//   - CWE-400: at most `PANEL_MAX` inputs; the panel is half the size of the inputs and freed after the product.
//   - NIST SP 800-218 PW.4: intrinsics only behind the run-time check of AVX2, FMA and F16C (`features_ok`).
// Dependencies: `std::arch` only.
// Remove: delete this file, its `pub mod panel_int16;` line in lib.rs, the `Int16` mode in `fast_kernels.rs` and the
//          `Int16` lines in nexus-runtime `input_panel.rs`.
// =============================================================================

use crate::panel::{check_product, PanelKind, PANEL_MAX};
use crate::TernaryError;

/// Columns that share a step size: one K-quant block.
const CHUNK: usize = 256;

/// Columns that share a scale in Q4_K, Q5_K and Q8_0. Their even and their odd members sit in one register each,
/// because that is how the codes come out of their bytes without a shuffle.
const RUN: usize = 32;

/// Default size of a panel part in bytes: half of a 32 KB first-level data cache.
const PART_BYTES: usize = 16 * 1024;

/// Sixteen inputs at a 32-byte boundary, so no load of the kernels crosses a cache line.
#[derive(Debug, Clone, Copy)]
#[repr(C, align(32))]
struct Lane16([i16; 16]);

/// Eight sums at a 32-byte boundary.
#[derive(Debug, Clone, Copy)]
#[repr(C, align(32))]
struct Sums8([i32; 8]);

/// 1 to [`PANEL_MAX`] inputs of equal length as 16-bit numbers. It fits all four weight formats, so products of one input
/// with several matrices can share it.
///
/// # Security
/// The fields are private and only [`Int16Panel::new`] fills them, so their lengths always match `cols` and `inputs`;
/// the unsafe kernels rely on that (CWE-125).
#[derive(Debug, Clone)]
pub struct Int16Panel {
    inputs: usize,
    cols: usize,
    /// `lanes[(2 r + o) * inputs + i]` holds the even (`o` = 0) or odd (`o` = 1) columns of run `r` of input `i`.
    lanes: Vec<Lane16>,
    /// `sums[c * inputs + i].0[r]` is the sum of run `r` of chunk `c`, for formats that subtract a minimum.
    sums: Vec<Sums8>,
    /// `steps[c * inputs + i]` is the value of one unit in chunk `c`; NaN when the chunk holds a non-finite value.
    steps: Vec<f32>,
}

impl Int16Panel {
    /// Rounds `xs` and lays them out. `None` when there are no or more than [`PANEL_MAX`] inputs, when their lengths
    /// differ or are not a multiple of 32, or when the processor lacks AVX2, FMA or F16C.
    pub fn new(xs: &[&[f32]]) -> Option<Self> {
        let inputs = xs.len();
        let cols = xs.first()?.len();
        // SECURITY: one checked length for every input; everything below and in the kernels follows from it (CWE-125).
        if inputs > PANEL_MAX
            || cols == 0
            || !cols.is_multiple_of(RUN)
            || xs.iter().any(|x| x.len() != cols)
            || !crate::fast_kernels::features_ok()
        {
            return None;
        }
        let chunks = cols.div_ceil(CHUNK);
        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut panel = Self {
            inputs,
            cols,
            lanes: vec![Lane16([0; 16]); cols / 16 * inputs],
            sums: vec![Sums8([0; 8]); chunks * inputs],
            steps: vec![0.0; chunks * inputs],
        };
        #[cfg(target_arch = "x86_64")]
        for (i, x) in xs.iter().enumerate() {
            // SAFETY: `features_ok` found AVX2; `x` has `cols` values and `i < inputs`, as the panel was sized for.
            unsafe { avx2::convert(x, i, &mut panel) };
        }
        Some(panel)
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
        self.matvec_with_part(kind, rows, data, outs, PART_BYTES)
    }

    /// [`Int16Panel::matvec`] with an explicit part size in bytes, for the kernel lab. The part size never changes a
    /// result.
    #[doc(hidden)]
    pub fn matvec_with_part(
        &self,
        kind: PanelKind,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_bytes: usize,
    ) -> Result<(), TernaryError> {
        check_product(kind, self.inputs, rows, self.cols, data, outs)?;
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: an `Int16Panel` exists only when `features_ok` found AVX2, FMA and F16C; its lengths follow from
            // `new`; `data` and `outs` were checked just above.
            unsafe { avx2::matvec(self, kind, rows, data, outs, part_bytes) };
            Ok(())
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            // `new` never returns a panel here; fail closed all the same.
            let _ = (part_bytes, &self.lanes, &self.sums, &self.steps);
            Err(TernaryError::InvalidBackend("int16 panel".into()))
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    //! AVX2 bodies of [`Int16Panel`].
    //!
    //! # Safety
    //! Every function needs AVX2, FMA and F16C. Pointers are formed from `rows`, `cols` and `inputs`, which
    //! [`Int16Panel::new`] and `check_product` checked against the lengths of the panel and of the weight bytes
    //! (CWE-125).

    use super::{Int16Panel, CHUNK, RUN};
    use crate::kquant::{reduce_lanes, Q4_K_BLOCK_BYTES, Q5_K_BLOCK_BYTES, Q6_K_BLOCK_BYTES};
    use crate::panel::avx2::{scale_and_min_codes, word};
    use crate::panel::PanelKind;
    use std::arch::x86_64::*;

    /// Rows worked on together. A panel part is read once per row, so it earns its place in the first-level cache.
    const ROWS: usize = 32;

    /// Registers of inputs per chunk and input.
    const CHUNK_LANES: usize = CHUNK / 16;

    /// Rounds one input to 16-bit numbers and writes it to its places in the panel.
    ///
    /// The step of a chunk is a power of two, so scaling is exact and only the rounding to whole numbers (to nearest,
    /// ties to even) loses anything.
    ///
    /// # Safety
    /// AVX2 must be available, `x` must have `p.cols` values and `i` must be below `p.inputs`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn convert(x: &[f32], i: usize, p: &mut Int16Panel) {
        let n = p.inputs;
        let one = _mm256_set1_epi16(1);
        let magnitude = _mm256_castsi256_ps(_mm256_set1_epi32(0x7fff_ffff));
        // `shuffle_ps` and `packs` work inside 128-bit halves; this puts their pairs back in column order.
        let order = _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7);
        for (c, part) in x.chunks(CHUNK).enumerate() {
            // Largest magnitude by its bits: for floats without a sign the order of the bits is the order of the values,
            // and infinity and NaN are above every finite value, so neither can get lost (CWE-754).
            let mut top = _mm256_setzero_si256();
            for v in part.as_chunks::<8>().0 {
                let v = _mm256_and_ps(_mm256_loadu_ps(v.as_ptr()), magnitude);
                top = _mm256_max_epi32(top, _mm256_castps_si256(v));
            }
            let mut bits = [0i32; 8];
            _mm256_storeu_si256(bits.as_mut_ptr() as *mut __m256i, top);
            let exponent = bits.iter().fold(0, |m, b| m.max(*b)) as u32 >> 23;
            match exponent {
                // SECURITY: a non-finite input makes every output NaN, never a harmless looking number (CWE-754).
                255 => {
                    p.steps[c * n + i] = f32::NAN;
                    continue;
                }
                // Below 2^-100 nothing can reach a sum that also holds a normal value: count the chunk as zeros, which
                // also keeps the factor below in range.
                0..=26 => continue,
                _ => {}
            }
            // The largest value is below 2^(exponent - 126); a step of 2^(exponent - 141) makes it less than 2^15.
            p.steps[c * n + i] = f32::from_bits((exponent - 14) << 23);
            let per_step = _mm256_set1_ps(f32::from_bits((268 - exponent) << 23));
            let mut runs = [_mm256_setzero_si256(); 8];
            for (r, v) in part.as_chunks::<RUN>().0.iter().enumerate() {
                let at = |k: usize| _mm256_mul_ps(_mm256_loadu_ps(v.as_ptr().add(8 * k)), per_step);
                let (a, b, c0, d) = (at(0), at(1), at(2), at(3));
                // 32,767.9 rounds to 32,768; `packs` then takes 32,767, one step off.
                let pack = |lo: __m256, hi: __m256| {
                    let both = _mm256_packs_epi32(_mm256_cvtps_epi32(lo), _mm256_cvtps_epi32(hi));
                    _mm256_permutevar8x32_epi32(both, order)
                };
                let even = pack(
                    _mm256_shuffle_ps::<0x88>(a, b),
                    _mm256_shuffle_ps::<0x88>(c0, d),
                );
                let odd = pack(
                    _mm256_shuffle_ps::<0xdd>(a, b),
                    _mm256_shuffle_ps::<0xdd>(c0, d),
                );
                let slot = (c * CHUNK_LANES + 2 * r) * n + i;
                _mm256_store_si256(p.lanes[slot].0.as_mut_ptr() as *mut __m256i, even);
                _mm256_store_si256(p.lanes[slot + n].0.as_mut_ptr() as *mut __m256i, odd);
                runs[r] =
                    _mm256_add_epi32(_mm256_madd_epi16(even, one), _mm256_madd_epi16(odd, one));
            }
            // Eight sums of eight numbers at once. A run adds up to at most 2^20.
            let four = |a: &[__m256i]| {
                _mm256_hadd_epi32(_mm256_hadd_epi32(a[0], a[1]), _mm256_hadd_epi32(a[2], a[3]))
            };
            let (lo, hi) = (four(&runs[..4]), four(&runs[4..]));
            let sum = _mm256_add_epi32(
                _mm256_permute2x128_si256::<0x20>(lo, hi),
                _mm256_permute2x128_si256::<0x31>(lo, hi),
            );
            _mm256_store_si256(p.sums[c * n + i].0.as_mut_ptr() as *mut __m256i, sum);
        }
    }

    /// How a K-quant block of 256 weights unpacks to whole numbers.
    ///
    /// A block has four stretches of 32 bytes with two 4-bit codes per byte. Read as sixteen 16-bit numbers, a stretch
    /// gives four registers with a shift and a mask each: the low codes of the even bytes, the low codes of the odd
    /// bytes, then the high codes of both.
    trait Format {
        /// Bytes per block.
        const BYTES: usize;
        /// The two runs of 32 weights (0 to 7) that the low and the high codes of each stretch belong to.
        const RUNS: [[usize; 2]; 4];
        /// Whether the block is summed in two halves.
        ///
        /// SECURITY: this keeps every sum inside 32 bits (CWE-190). An input is at most 2^15 in size and a lane of the
        /// sum takes 8 products per stretch. Largest weight (code times scale code) and largest sum:
        /// Q4_K 15 * 63 = 945, 4 stretches: 0.99e9. Q5_K 31 * 63 = 1,953, 4 stretches: 2,047,868,928. Q6_K
        /// -32 * -128 = 4,096, 2 stretches: 16 * 4,096 * 32,767 = 2,147,418,112, or -2^31 with an input of -32,768.
        /// All fit -2^31 .. 2^31 - 1.
        const SPLIT: bool;
        /// Whether a minimum per run is subtracted.
        const MIN: bool;

        /// The scale codes as 16-bit numbers: number `r` of the lower half of the register is for the first sixteen
        /// weights of run `r`, number `r` of the upper half for the other sixteen.
        ///
        /// # Safety
        /// AVX2 must be available and `blk` must point to [`Format::BYTES`] readable bytes.
        unsafe fn scales(blk: *const u8) -> __m256i;

        /// The codes of stretch `S` as 16-bit numbers: run `RUNS[S][0]` even and odd, run `RUNS[S][1]` even and odd.
        ///
        /// # Safety
        /// As [`Format::scales`].
        unsafe fn codes<const S: usize>(blk: *const u8) -> [__m256i; 4];

        /// The factor of the scale codes and of the minimum codes (0 without a minimum).
        ///
        /// # Safety
        /// F16C must be available and `blk` must point to [`Format::BYTES`] readable bytes.
        unsafe fn factors(blk: *const u8) -> [f32; 2];
    }

    /// The four registers of 4-bit codes in 32 bytes (see [`Format`]).
    ///
    /// # Safety
    /// AVX2 must be available and `at` must point to 32 readable bytes.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn nibbles(at: *const u8) -> [__m256i; 4] {
        let v = _mm256_loadu_si256(at as *const __m256i);
        let low = _mm256_set1_epi16(0x000f);
        [
            _mm256_and_si256(v, low),
            _mm256_and_si256(_mm256_srli_epi16::<8>(v), low),
            _mm256_and_si256(_mm256_srli_epi16::<4>(v), low),
            _mm256_srli_epi16::<12>(v),
        ]
    }

    /// Every 16-bit number of `v` shifted right by `by` bits; a constant `by` becomes an immediate.
    ///
    /// # Safety
    /// AVX2 must be available.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn right(v: __m256i, by: usize) -> __m256i {
        _mm256_srl_epi16(v, _mm_cvtsi32_si128(by as i32))
    }

    /// The first two half floats at `p`. Half to single precision is exact.
    ///
    /// # Safety
    /// F16C must be available and `p` must point to four readable bytes.
    #[inline]
    #[target_feature(enable = "avx2,f16c")]
    unsafe fn halves(p: *const u8) -> [f32; 2] {
        let v = _mm_cvtph_ps(_mm_cvtsi32_si128(word(p) as i32));
        [_mm_cvtss_f32(v), _mm_cvtss_f32(_mm_movehdup_ps(v))]
    }

    /// The scale codes of a Q4_K or Q5_K block for [`Format::scales`]: one per run, so both halves are the same.
    ///
    /// # Safety
    /// AVX2 must be available and `blk` must point to 16 readable bytes.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn run_scales(blk: *const u8) -> __m256i {
        let codes = _mm_cvtsi64_si128(scale_and_min_codes(blk).0 as i64);
        _mm256_broadcastsi128_si256(_mm_cvtepu8_epi16(codes))
    }

    /// Q4_K: header, then the four stretches.
    struct Q4k;

    impl Format for Q4k {
        const BYTES: usize = Q4_K_BLOCK_BYTES;
        const RUNS: [[usize; 2]; 4] = [[0, 1], [2, 3], [4, 5], [6, 7]];
        const SPLIT: bool = false;
        const MIN: bool = true;

        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn scales(blk: *const u8) -> __m256i {
            run_scales(blk)
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn codes<const S: usize>(blk: *const u8) -> [__m256i; 4] {
            // SAFETY: bytes 16 + 32 S .. 48 + 32 S, at most 144.
            nibbles(blk.add(16 + 32 * S))
        }

        #[inline]
        #[target_feature(enable = "avx2,f16c")]
        unsafe fn factors(blk: *const u8) -> [f32; 2] {
            halves(blk)
        }
    }

    /// Q5_K: as Q4_K with 32 bytes of fifth bits before the stretches. Bits `2 S` and `2 S + 1` of byte `l` belong to
    /// weight `l` of the two runs of stretch `S`.
    struct Q5k;

    impl Format for Q5k {
        const BYTES: usize = Q5_K_BLOCK_BYTES;
        const RUNS: [[usize; 2]; 4] = Q4k::RUNS;
        const SPLIT: bool = false;
        const MIN: bool = true;

        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn scales(blk: *const u8) -> __m256i {
            run_scales(blk)
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn codes<const S: usize>(blk: *const u8) -> [__m256i; 4] {
            // SAFETY: fifth bits in bytes 16..48; the stretch in bytes 48 + 32 S .. 80 + 32 S, at most 176.
            let bits = _mm256_loadu_si256(blk.add(16) as *const __m256i);
            let [a, b, c, d] = nibbles(blk.add(48 + 32 * S));
            let fifth = _mm256_set1_epi16(0x0010);
            // Moves the wanted bit to bit 4 of its 16-bit number. The even byte is the lower one.
            let or = |v, bit| _mm256_or_si256(v, _mm256_and_si256(bit, fifth));
            [
                or(a, right(_mm256_slli_epi16::<4>(bits), 2 * S)),
                or(b, right(bits, 4 + 2 * S)),
                or(c, right(_mm256_slli_epi16::<3>(bits), 2 * S)),
                or(d, right(bits, 5 + 2 * S)),
            ]
        }

        #[inline]
        #[target_feature(enable = "avx2,f16c")]
        unsafe fn factors(blk: *const u8) -> [f32; 2] {
            halves(blk)
        }
    }

    /// Q6_K: two halves of 128 weights. A half has two stretches, whose low codes are its runs 0 and 1 and whose high
    /// codes are its runs 2 and 3, and 32 bytes with the upper two bits of the four runs. Codes are offset by 32. Each
    /// run has two signed scale codes.
    struct Q6k;

    impl Format for Q6k {
        const BYTES: usize = Q6_K_BLOCK_BYTES;
        const RUNS: [[usize; 2]; 4] = [[0, 2], [1, 3], [4, 6], [5, 7]];
        const SPLIT: bool = true;
        const MIN: bool = false;

        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn scales(blk: *const u8) -> __m256i {
            // SAFETY: sixteen scale codes in bytes 192..208. Even ones go to the lower half, odd ones to the upper half.
            let codes = _mm_loadu_si128(blk.add(192) as *const __m128i);
            let order = _mm_setr_epi8(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15);
            _mm256_cvtepi8_epi16(_mm_shuffle_epi8(codes, order))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn codes<const S: usize>(blk: *const u8) -> [__m256i; 4] {
            let (half, k) = (S / 2, S % 2);
            // SAFETY: low bits in bytes 0..128 (32 per stretch), upper bits in 128..192 (32 per half).
            let [a, b, c, d] = nibbles(blk.add(32 * S));
            let bits = _mm256_loadu_si256(blk.add(128 + 32 * half) as *const __m256i);
            let (pair, offset) = (_mm256_set1_epi16(0x0030), _mm256_set1_epi16(32));
            // Bits 2 k (low codes) and 2 k + 4 (high codes) of a byte move to bits 4 and 5.
            let full = |v, bits| {
                _mm256_sub_epi16(_mm256_or_si256(v, _mm256_and_si256(bits, pair)), offset)
            };
            [
                full(a, right(_mm256_slli_epi16::<4>(bits), 2 * k)),
                full(b, right(bits, 4 + 2 * k)),
                full(c, right(bits, 2 * k)),
                full(d, right(bits, 8 + 2 * k)),
            ]
        }

        #[inline]
        #[target_feature(enable = "avx2,f16c")]
        unsafe fn factors(blk: *const u8) -> [f32; 2] {
            // SAFETY: `d` in bytes 208..210, the last two of the block.
            let bits = u16::from_le_bytes(*(blk.add(208) as *const [u8; 2]));
            let d = _mm_cvtss_f32(_mm_cvtph_ps(_mm_cvtsi32_si128(i32::from(bits))));
            [d, 0.0]
        }
    }

    /// Adds the products of stretch `S` of a block to the sums of all inputs.
    ///
    /// # Safety
    /// As the module; `x` must point to the registers of the block's chunk ([`CHUNK_LANES`] per input).
    #[inline]
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn stretch<F: Format, const N: usize, const S: usize>(
        blk: *const u8,
        scales: __m256i,
        x: *const super::Lane16,
        acc: &mut [__m256i; N],
    ) {
        let [low, high] = F::RUNS[S];
        // Copies number `r` of each half to the whole half.
        let scale = |r: usize| {
            _mm256_shuffle_epi8(
                scales,
                _mm256_set1_epi16((((2 * r + 1) << 8) | (2 * r)) as i16),
            )
        };
        let (s0, s1) = (scale(low), scale(high));
        let [a, b, c, d] = F::codes::<S>(blk);
        // Code times scale code fits 16 bits (`Format::SPLIT`), so one multiplication serves all inputs.
        let w = [
            _mm256_mullo_epi16(a, s0),
            _mm256_mullo_epi16(b, s0),
            _mm256_mullo_epi16(c, s1),
            _mm256_mullo_epi16(d, s1),
        ];
        let lanes = [2 * low, 2 * low + 1, 2 * high, 2 * high + 1];
        for (i, sum) in acc.iter_mut().enumerate() {
            for (wk, lane) in w.iter().zip(lanes) {
                // SAFETY: `lane < CHUNK_LANES` and `i < N`, inside the registers of this chunk.
                let v = _mm256_load_si256((*x.add(lane * N + i)).0.as_ptr() as *const __m256i);
                *sum = _mm256_add_epi32(*sum, _mm256_madd_epi16(*wk, v));
            }
        }
    }

    /// Adds one K-quant block to the row sums of all inputs.
    ///
    /// # Safety
    /// As the module; `blk` must point to a whole block and `c` must be its chunk.
    #[inline]
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn block<F: Format, const N: usize>(
        blk: *const u8,
        p: &Int16Panel,
        c: usize,
        total: &mut [__m256; N],
    ) {
        let scales = F::scales(blk);
        let [d, dmin] = F::factors(blk);
        let (d, dmin) = (_mm256_set1_ps(d), _mm256_set1_ps(dmin));
        let x = p.lanes.as_ptr().add(c * CHUNK_LANES * N);
        let steps = p.steps.as_ptr().add(c * N);
        let mut acc = [_mm256_setzero_si256(); N];
        stretch::<F, N, 0>(blk, scales, x, &mut acc);
        stretch::<F, N, 1>(blk, scales, x, &mut acc);
        if F::SPLIT {
            for i in 0..N {
                let part = _mm256_mul_ps(_mm256_cvtepi32_ps(acc[i]), d);
                total[i] = _mm256_fmadd_ps(part, _mm256_broadcast_ss(&*steps.add(i)), total[i]);
            }
            acc = [_mm256_setzero_si256(); N];
        }
        stretch::<F, N, 2>(blk, scales, x, &mut acc);
        stretch::<F, N, 3>(blk, scales, x, &mut acc);
        let mins = if F::MIN {
            _mm256_cvtepu8_epi32(_mm_cvtsi64_si128(scale_and_min_codes(blk).1 as i64))
        } else {
            _mm256_setzero_si256()
        };
        for i in 0..N {
            let mut part = _mm256_mul_ps(_mm256_cvtepi32_ps(acc[i]), d);
            if F::MIN {
                // At most 63 * 2^20 per lane.
                let sums = _mm256_load_si256(p.sums[c * N + i].0.as_ptr() as *const __m256i);
                let min = _mm256_cvtepi32_ps(_mm256_mullo_epi32(mins, sums));
                part = _mm256_fnmadd_ps(min, dmin, part);
            }
            total[i] = _mm256_fmadd_ps(part, _mm256_broadcast_ss(&*steps.add(i)), total[i]);
        }
    }

    /// Adds the Q8_0 blocks `blocks` of one chunk to the row sums of all inputs. The scales of the blocks differ, so
    /// each block's whole-number sum becomes a float; the step of the chunk is applied once at the end.
    ///
    /// # Safety
    /// As the module; `blk` must point to that many blocks and `c` must be their chunk.
    #[inline]
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn q8_chunk<const N: usize>(
        blk: *const u8,
        blocks: usize,
        p: &Int16Panel,
        c: usize,
        total: &mut [__m256; N],
    ) {
        let x = p.lanes.as_ptr().add(c * CHUNK_LANES * N);
        let steps = p.steps.as_ptr().add(c * N);
        let mut part = [_mm256_setzero_ps(); N];
        for b in 0..blocks {
            let blk = blk.add(b * 34);
            let bits = u16::from_le_bytes(*(blk as *const [u8; 2]));
            let d = _mm256_broadcastss_ps(_mm_cvtph_ps(_mm_cvtsi32_si128(i32::from(bits))));
            // SAFETY: 32 codes in bytes 2..34 of the block. Signed codes of the even (lower) and odd (upper) bytes.
            let v = _mm256_loadu_si256(blk.add(2) as *const __m256i);
            let even = _mm256_srai_epi16::<8>(_mm256_slli_epi16::<8>(v));
            let odd = _mm256_srai_epi16::<8>(v);
            for (i, t) in part.iter_mut().enumerate() {
                // SAFETY: `b < 8` runs per chunk and `i < N`, inside the registers of this chunk.
                let at = |k: usize| {
                    _mm256_load_si256((*x.add((2 * b + k) * N + i)).0.as_ptr() as *const __m256i)
                };
                // Four products of at most 128 * 2^15 per lane (CWE-190).
                let sum = _mm256_add_epi32(
                    _mm256_madd_epi16(even, at(0)),
                    _mm256_madd_epi16(odd, at(1)),
                );
                *t = _mm256_fmadd_ps(_mm256_cvtepi32_ps(sum), d, *t);
            }
        }
        for i in 0..N {
            total[i] = _mm256_fmadd_ps(part[i], _mm256_broadcast_ss(&*steps.add(i)), total[i]);
        }
    }

    /// Runs `chunk(row bytes, first chunk, last chunk, sums)` over a matrix in parts that stay in the first-level cache
    /// and writes the row sums.
    ///
    /// # Safety
    /// As the module; `N` must be `p.inputs`, and `data` must hold exactly `rows` rows of `row_bytes` bytes.
    #[inline]
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn rows_in_parts<const N: usize>(
        p: &Int16Panel,
        rows: usize,
        row_bytes: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_bytes: usize,
        chunk: impl Fn(*const u8, usize, &mut [__m256; N]),
    ) {
        debug_assert!(N == p.inputs && data.len() == rows * row_bytes);
        let chunks = p.cols.div_ceil(CHUNK);
        let part = (part_bytes / (CHUNK * 2 * N)).max(1);
        let zero = _mm256_setzero_ps();
        // Row sums wait here while the next columns of the other rows are worked on.
        let mut totals = [[zero; N]; ROWS];
        for row0 in (0..rows).step_by(ROWS) {
            let here = ROWS.min(rows - row0);
            totals[..here].fill([zero; N]);
            for chunk0 in (0..chunks).step_by(part) {
                let chunk1 = (chunk0 + part).min(chunks);
                for (ri, total) in totals[..here].iter_mut().enumerate() {
                    // SAFETY: row `row0 + ri < rows`; `data` holds exactly `rows * row_bytes` bytes.
                    let row = data.as_ptr().add((row0 + ri) * row_bytes);
                    let mut t = *total;
                    for c in chunk0..chunk1 {
                        chunk(row, c, &mut t);
                    }
                    *total = t;
                }
            }
            for (ri, total) in totals[..here].iter().enumerate() {
                for (o, t) in outs.iter_mut().zip(total) {
                    let mut lanes = [0.0f32; 8];
                    _mm256_storeu_ps(lanes.as_mut_ptr(), *t);
                    o[row0 + ri] = reduce_lanes(&lanes);
                }
            }
        }
    }

    /// A K-quant matrix.
    ///
    /// # Safety
    /// As [`rows_in_parts`]; the width must be a multiple of 256.
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn k_rows<F: Format, const N: usize>(
        p: &Int16Panel,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_bytes: usize,
    ) {
        let row_bytes = p.cols / CHUNK * F::BYTES;
        rows_in_parts::<N>(p, rows, row_bytes, data, outs, part_bytes, |row, c, t| {
            // SAFETY: chunk `c` of the row is one block.
            unsafe { block::<F, N>(row.add(c * F::BYTES), p, c, t) }
        });
    }

    /// A Q8_0 matrix. The last chunk may have fewer than eight blocks.
    ///
    /// # Safety
    /// As [`rows_in_parts`].
    #[target_feature(enable = "avx2,fma,f16c")]
    unsafe fn q8_rows<const N: usize>(
        p: &Int16Panel,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_bytes: usize,
    ) {
        let blocks = p.cols / RUN;
        rows_in_parts::<N>(p, rows, blocks * 34, data, outs, part_bytes, |row, c, t| {
            // SAFETY: blocks `8 c .. 8 c + 8` of the row, cut at its end.
            unsafe { q8_chunk::<N>(row.add(c * 8 * 34), 8.min(blocks - 8 * c), p, c, t) }
        });
    }

    /// Picks the compiled copy for the format and the number of inputs, so that all sums live in registers.
    ///
    /// # Safety
    /// AVX2, FMA and F16C must be available; `check_product` must have accepted the arguments.
    pub(super) unsafe fn matvec(
        p: &Int16Panel,
        kind: PanelKind,
        rows: usize,
        data: &[u8],
        outs: &mut [&mut [f32]],
        part_bytes: usize,
    ) {
        macro_rules! by_inputs {
            ($name:ident $(, $t:tt)*) => {
                match p.inputs {
                    1 => $name::<$($t,)* 1>(p, rows, data, outs, part_bytes),
                    2 => $name::<$($t,)* 2>(p, rows, data, outs, part_bytes),
                    3 => $name::<$($t,)* 3>(p, rows, data, outs, part_bytes),
                    4 => $name::<$($t,)* 4>(p, rows, data, outs, part_bytes),
                    5 => $name::<$($t,)* 5>(p, rows, data, outs, part_bytes),
                    6 => $name::<$($t,)* 6>(p, rows, data, outs, part_bytes),
                    7 => $name::<$($t,)* 7>(p, rows, data, outs, part_bytes),
                    8 => $name::<$($t,)* 8>(p, rows, data, outs, part_bytes),
                    // SECURITY: `Int16Panel::new` allows 1 to 8 only; a wrong count must never pass (CWE-697).
                    n => unreachable!("a panel of {n} inputs"),
                }
            };
        }
        match kind {
            PanelKind::Q4K => by_inputs!(k_rows, Q4k),
            PanelKind::Q5K => by_inputs!(k_rows, Q5k),
            PanelKind::Q6K => by_inputs!(k_rows, Q6k),
            PanelKind::Q8 => by_inputs!(q8_rows),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fast_kernels::features_ok;
    use crate::kquant::{dequant_block_q4_k, dequant_block_q5_k, dequant_block_q6_k, QK_K};
    use crate::ops::{f16_to_f32, f32_to_f16};

    /// Small deterministic generator (xorshift), so failures are reproducible.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 >> 24
        }
        fn input(&mut self, cols: usize) -> Vec<f32> {
            // Different sizes from chunk to chunk, as in real activations.
            (0..cols)
                .map(|j| {
                    let v = (self.next() % 200_001) as f32 / 100_000.0 - 1.0;
                    v * [1.0, 0.03, 40.0][j / CHUNK % 3]
                })
                .collect()
        }
    }

    /// Random blocks with the half floats of every block set to `d` (and a small minimum factor).
    fn matrix(rng: &mut Rng, kind: PanelKind, rows: usize, cols: usize, d: f32) -> Vec<u8> {
        let bytes = kind.block_bytes();
        let mut data = vec![0u8; rows * cols / kind.block_elems() * bytes];
        for blk in data.chunks_exact_mut(bytes) {
            blk.fill_with(|| rng.next() as u8);
            let d = f32_to_f16(d).to_le_bytes();
            match kind {
                PanelKind::Q4K | PanelKind::Q5K => {
                    blk[0..2].copy_from_slice(&d);
                    blk[2..4].copy_from_slice(&f32_to_f16(0.01).to_le_bytes());
                }
                PanelKind::Q6K => blk[208..210].copy_from_slice(&d),
                PanelKind::Q8 => blk[0..2].copy_from_slice(&d),
            }
        }
        data
    }

    /// The weights of a matrix as floats, with the decoders of the exact kernels.
    fn weights(kind: PanelKind, data: &[u8]) -> Vec<f32> {
        let mut out = Vec::new();
        for blk in data.chunks_exact(kind.block_bytes()) {
            let mut y = [0.0f32; QK_K];
            match kind {
                PanelKind::Q4K => dequant_block_q4_k(blk.try_into().unwrap(), &mut y),
                PanelKind::Q5K => dequant_block_q5_k(blk.try_into().unwrap(), &mut y),
                PanelKind::Q6K => dequant_block_q6_k(blk.try_into().unwrap(), &mut y),
                PanelKind::Q8 => {
                    let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
                    out.extend(blk[2..].iter().map(|q| *q as i8 as f32 * d));
                    continue;
                }
            }
            out.extend(y);
        }
        out
    }

    /// The input as the panel must see it, written down independently of the vector code: multiples of the smallest
    /// power of two that makes every value of the chunk fit 16 bits.
    fn rounded(x: &[f32]) -> Vec<f64> {
        x.chunks(CHUNK)
            .flat_map(|part| {
                let top = part.iter().fold(0.0f32, |m, v| m.max(v.abs()));
                let mut step = 2.0f64.powi(-140);
                while f64::from(top) >= step * 32_768.0 {
                    step *= 2.0;
                }
                part.iter()
                    .map(move |v| {
                        let units = (f64::from(*v) / step).round_ties_even();
                        units.clamp(-32_768.0, 32_767.0) * step
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Product of every row with an input in double precision, and the sum of the sizes of its terms.
    fn reference(w: &[f32], x: &[f64]) -> Vec<(f64, f64)> {
        w.chunks_exact(x.len())
            .map(|row| {
                row.iter().zip(x).fold((0.0, 0.0), |(sum, size), (a, b)| {
                    let t = f64::from(*a) * b;
                    (sum + t, size + t.abs())
                })
            })
            .collect()
    }

    fn run(kind: PanelKind, rows: usize, data: &[u8], xs: &[&[f32]], part: usize) -> Vec<Vec<f32>> {
        let panel = Int16Panel::new(xs).unwrap();
        assert_eq!(panel.inputs(), xs.len());
        let mut outs = vec![vec![f32::NAN; rows]; xs.len()];
        let mut slices: Vec<&mut [f32]> = outs.iter_mut().map(|o| o.as_mut_slice()).collect();
        panel
            .matvec_with_part(kind, rows, data, &mut slices, part)
            .unwrap();
        outs
    }

    fn bits(v: &[f32]) -> Vec<u32> {
        v.iter().map(|x| x.to_bits()).collect()
    }

    /// Widths to test: whole K-quant blocks, and for Q8_0 also rows that end inside a chunk.
    fn widths(kind: PanelKind) -> &'static [usize] {
        match kind {
            PanelKind::Q8 => &[32, 96, 256, 544, 1024],
            _ => &[256, 1024],
        }
    }

    #[test]
    fn products_match_a_double_precision_reference_on_the_rounded_inputs() {
        if !features_ok() {
            return;
        }
        let mut rng = Rng(0x1357_9BDF);
        for kind in PanelKind::ALL {
            for &cols in widths(kind) {
                let rows = 35;
                let data = matrix(&mut rng, kind, rows, cols, 0.002);
                let w = weights(kind, &data);
                let own: Vec<Vec<f32>> = (0..3).map(|_| rng.input(cols)).collect();
                let xs: Vec<&[f32]> = own.iter().map(|x| x.as_slice()).collect();
                for (x, out) in own.iter().zip(run(kind, rows, &data, &xs, PART_BYTES)) {
                    for (got, (want, size)) in out.iter().zip(reference(&w, &rounded(x))) {
                        assert!(
                            (f64::from(*got) - want).abs() <= 1e-6 * size,
                            "{} {cols}: {got} instead of {want}",
                            kind.as_str()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn one_input_alone_and_among_others_gives_the_same_bits() {
        if !features_ok() {
            return;
        }
        let mut rng = Rng(0x2468_ACE1);
        for kind in PanelKind::ALL {
            for &cols in widths(kind) {
                let rows = 67;
                let data = matrix(&mut rng, kind, rows, cols, 0.002);
                let own: Vec<Vec<f32>> = (0..PANEL_MAX).map(|_| rng.input(cols)).collect();
                let alone: Vec<Vec<u32>> = own
                    .iter()
                    .map(|x| bits(&run(kind, rows, &data, &[x], PART_BYTES)[0]))
                    .collect();
                for n in 1..=PANEL_MAX {
                    let xs: Vec<&[f32]> = own[..n].iter().map(|x| x.as_slice()).collect();
                    // Smallest part (one chunk), the default, and whole rows.
                    for part in [1, PART_BYTES, usize::MAX] {
                        for (i, out) in run(kind, rows, &data, &xs, part).iter().enumerate() {
                            assert_eq!(bits(out), alone[i], "{} {cols}: {i} of {n}", kind.as_str());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_largest_codes_and_inputs_stay_inside_32_bits() {
        if !features_ok() {
            return;
        }
        let (rows, cols) = (2, 512);
        // Just below a power of two: rounds to 32,767 units with a plus and to -32,768 with a minus sign.
        let top = 1.0f32.next_down();
        for kind in PanelKind::ALL {
            // Every code and scale code as large as the format allows, then the most negative products.
            for fill in [0xffu8, 0x00, 0x80, 0x7f] {
                let mut data = matrix(&mut Rng(1), kind, rows, cols, 1.0);
                for blk in data.chunks_exact_mut(kind.block_bytes()) {
                    match kind {
                        PanelKind::Q4K | PanelKind::Q5K => blk[4..].fill(0xff),
                        PanelKind::Q6K => {
                            blk[..192].fill(if fill < 0x80 { 0x00 } else { 0xff });
                            blk[192..208].fill(if fill == 0x80 || fill == 0 {
                                0x80
                            } else {
                                0x7f
                            });
                        }
                        PanelKind::Q8 => blk[2..].fill(fill),
                    }
                }
                let w = weights(kind, &data);
                for x in [vec![top; cols], vec![-top; cols]] {
                    let out = &run(kind, rows, &data, &[&x], PART_BYTES)[0];
                    for (got, (want, size)) in out.iter().zip(reference(&w, &rounded(&x))) {
                        assert!(
                            (f64::from(*got) - want).abs() <= 1e-6 * size,
                            "{} fill {fill:#x}: {got} instead of {want}",
                            kind.as_str()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_non_finite_input_is_not_hidden_and_does_not_touch_the_others() {
        if !features_ok() {
            return;
        }
        let mut rng = Rng(0xBAD_F00D);
        let (rows, cols) = (5, 512);
        for kind in PanelKind::ALL {
            let data = matrix(&mut rng, kind, rows, cols, 0.002);
            let own: Vec<Vec<f32>> = (0..3).map(|_| rng.input(cols)).collect();
            for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
                let mut broken = own[1].clone();
                broken[300] = bad;
                let outs = run(kind, rows, &data, &[&own[0], &broken, &own[2]], PART_BYTES);
                assert!(
                    outs[1].iter().all(|v| v.is_nan()),
                    "{} {bad}",
                    kind.as_str()
                );
                for i in [0, 2] {
                    let alone = run(kind, rows, &data, &[&own[i]], PART_BYTES);
                    assert_eq!(bits(&outs[i]), bits(&alone[0]));
                }
            }
            // Zeros, values too small to matter, and values near the end of the range.
            for size in [0.0f32, 1e-38, 1e-44, 1e30] {
                let x: Vec<f32> = own[0].iter().map(|v| v * size).collect();
                let out = &run(kind, rows, &data, &[&x], PART_BYTES)[0];
                let most = weights(kind, &data)
                    .iter()
                    .fold(0.0f32, |m, w| m.max(w.abs()));
                for v in out {
                    assert!(v.is_finite() && v.abs() <= most * 40.0 * size * cols as f32);
                }
            }
        }
    }

    /// The mount self-test (`mount_probe.rs`) sends small whole numbers and scales that are powers of two through the
    /// kernels in use and expects the exact result, so this mode must give it too.
    #[test]
    fn small_whole_numbers_come_out_exactly() {
        if !features_ok() {
            return;
        }
        let mut rng = Rng(77);
        let (rows, cols) = (4, 96);
        let data = matrix(&mut rng, PanelKind::Q8, rows, cols, 0.25);
        let x: Vec<f32> = (0..cols)
            .map(|_| (rng.next() % 255) as f32 - 127.0)
            .collect();
        let out = &run(PanelKind::Q8, rows, &data, &[&x], PART_BYTES)[0];
        for (row, got) in data.chunks_exact(cols / 32 * 34).zip(out) {
            let sum: i64 = row
                .as_chunks::<34>()
                .0
                .iter()
                .flat_map(|blk| blk[2..].iter())
                .zip(&x)
                .map(|(q, v)| i64::from(*q as i8) * *v as i64)
                .sum();
            assert_eq!(*got, sum as f32 * 0.25);
        }
    }

    #[test]
    fn wrong_sizes_are_refused() {
        let x = vec![1.0f32; 256];
        assert!(Int16Panel::new(&[]).is_none());
        assert!(Int16Panel::new(&[&[]]).is_none());
        assert!(Int16Panel::new(&[&x[..250]]).is_none());
        assert!(Int16Panel::new(&[&x, &x[..128]]).is_none());
        assert!(Int16Panel::new(&[x.as_slice(); PANEL_MAX + 1]).is_none());
        if !features_ok() {
            return;
        }
        let panel = Int16Panel::new(&[&x, &x]).unwrap();
        for kind in PanelKind::ALL {
            let row = 256 / kind.block_elems() * kind.block_bytes();
            let data = vec![0u8; 3 * row];
            let (mut a, mut b) = (vec![0.0; 2], vec![0.0; 2]);
            // Zero rows, a byte too few or too many, a missing output, and outputs of the wrong length.
            assert!(panel.matvec(kind, 0, &[], &mut [&mut [], &mut []]).is_err());
            for len in [2 * row - 1, 2 * row + 1] {
                assert!(panel
                    .matvec(kind, 2, &data[..len], &mut [&mut a, &mut b])
                    .is_err());
            }
            assert!(panel
                .matvec(kind, 2, &data[..2 * row], &mut [&mut a])
                .is_err());
            assert!(panel.matvec(kind, 3, &data, &mut [&mut a, &mut b]).is_err());
            assert!(panel
                .matvec(kind, usize::MAX, &data, &mut [&mut a, &mut b])
                .is_err());
            assert!(panel
                .matvec(kind, 2, &data[..2 * row], &mut [&mut a, &mut b])
                .is_ok());
        }
        // A width of whole runs but not of whole K-quant blocks fits Q8_0 only.
        let narrow = Int16Panel::new(&[&x[..96]]).unwrap();
        let mut out = vec![0.0; 1];
        assert!(narrow
            .matvec(PanelKind::Q4K, 1, &[0; 144], &mut [&mut out])
            .is_err());
        assert!(narrow
            .matvec(PanelKind::Q8, 1, &[0; 3 * 34], &mut [&mut out])
            .is_ok());
    }
}
