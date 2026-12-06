// =============================================================================
// File: crates/nexus-ternary-kernels/src/fast_kernels.rs
// Purpose: Faster CPU kernels for the two dense weight types that dominate CPU decode today
//          (roadmap `RTM-5` / `RTM-7`, docs/roadmap/RUNTIME-METHODS-PLAN.md). Measured
//          2026-12-05: the shipped Q8_0 kernel streams about 24 % of memory bandwidth and the
//          F16 kernel is 3.9x slower than Q8_0 per model, because both convert numbers one at
//          a time in scalar code inside the hot loop.
//
//          Modes, chosen once per process by `NEXUS_CPU_KERNELS`:
//            exact   (default) - bit-identical to the classic kernels: same lanes, same
//                      operation order, same horizontal sums; only the f16 -> f32
//                      conversions move to the hardware F16C instruction (exact by IEEE 754).
//            fast    - Q8_0 block sums stay in a vector register and are scaled with one FMA;
//                      one horizontal sum per row. Same accuracy class, reassociated, so
//                      not bit-identical (opt-in).
//            int8    - `fast` plus activations quantised to Q8 per 32 values and integer
//                      dot products (the llama.cpp `vec_dot_q8_0_q8_0` scheme); lossy in the
//                      activation, about 0.8 % of RMS in the lab (opt-in).
//            classic - the original kernels in `simd.rs` (this file is bypassed).
//          Every mode falls back to the classic kernels when AVX2+FMA+F16C are missing (all
//          non-x86_64 targets keep their NEON/scalar paths).
//
//          Removal: delete this file, the `mod fast_kernels;` line in lib.rs and the two
//          `fast_kernels::try_*` lines in ops.rs.
// Inputs:  borrowed weight bytes (untrusted model content), f32 activations.
// Outputs: f32 output vectors.
// Trust boundaries: weight bytes come from model files; dimensions from manifests.
// Security controls:
//   - CWE-125 / CWE-787: the callers' validators (`validate_q8_0_args`, `validate_f16_args`)
//     run before any unsafe loop; this file re-checks the same exact sizes (defence in depth)
//     and returns `None` (classic path) on any mismatch.
//   - CWE-20: unknown `NEXUS_CPU_KERNELS` values fall back to `exact` and are reported once.
//   - CWE-400: the int8 mode's activation buffers are thread-local and sized by `cols`, which
//     the caller already bounds by the model's validated dimensions.
//   - NIST SP 800-218 PW.4: unsafe intrinsics only behind runtime feature detection.
// Dependencies: `std::arch` only.
// =============================================================================

use crate::TernaryError;
use std::sync::OnceLock;

/// Kernel selection for the process (see the module header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuKernelMode {
    /// Original kernels.
    Classic,
    /// Bit-identical, hardware f16 conversion.
    Exact,
    /// Vector accumulation across Q8_0 blocks (reassociated).
    Fast,
    /// `Fast` plus int8 activations (lossy).
    Int8,
}

impl CpuKernelMode {
    /// Parses a mode name; `None` for unknown names.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "classic" => Some(Self::Classic),
            "exact" | "" => Some(Self::Exact),
            "fast" => Some(Self::Fast),
            "int8" => Some(Self::Int8),
            _ => None,
        }
    }
    /// Stable name for logs and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Exact => "exact",
            Self::Fast => "fast",
            Self::Int8 => "int8",
        }
    }
}

/// The process-wide mode from `NEXUS_CPU_KERNELS` (read once), downgraded to `Classic` when
/// the CPU lacks AVX2, FMA or F16C.
pub fn cpu_kernel_mode() -> CpuKernelMode {
    static MODE: OnceLock<CpuKernelMode> = OnceLock::new();
    *MODE.get_or_init(|| {
        let raw = std::env::var("NEXUS_CPU_KERNELS").unwrap_or_default();
        let mode = CpuKernelMode::parse(&raw).unwrap_or_else(|| {
            // SECURITY: the value is not echoed (it could be anything); only the fallback is named (CWE-117).
            eprintln!("[nexus-kernels] unknown NEXUS_CPU_KERNELS value; using 'exact'");
            CpuKernelMode::Exact
        });
        if mode != CpuKernelMode::Classic && !features_ok() {
            return CpuKernelMode::Classic;
        }
        mode
    })
}

/// True when AVX2, FMA and F16C are all available at runtime.
pub fn features_ok() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
            && std::arch::is_x86_feature_detected!("f16c")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Converts IEEE 754 half-precision bit patterns to `f32` with the hardware F16C instruction (8 per step).
///
/// Used by compressed KV pages (`nexus-runtime` `kv_store`, `NEXUS_KV_DTYPE=f16`). Half-to-float is exact for
/// every finite value and infinity, so the result is bit-identical to a scalar decoder; a signalling NaN comes
/// back quieted. Returns `false` (and writes nothing) when the CPU lacks AVX + F16C or the lengths differ, so the
/// caller keeps its own scalar loop.
///
/// # Security
/// Lengths are checked before the unsafe block; loads and stores stay inside the two slices (CWE-125/787).
pub fn try_halves_to_f32(src: &[u16], dst: &mut [f32]) -> bool {
    if src.len() != dst.len() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx") && std::arch::is_x86_feature_detected!("f16c") {
            // SAFETY: AVX + F16C detected above; lengths are equal, checked above.
            unsafe { halves_to_f32_f16c(src, dst) };
            return true;
        }
    }
    false
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx,f16c")]
unsafe fn halves_to_f32_f16c(src: &[u16], dst: &mut [f32]) {
    use std::arch::x86_64::*;
    let n = src.len();
    let mut i = 0;
    // SECURITY: `i + 8 <= n` keeps every 8-wide load and store inside both slices (CWE-125/787).
    while i + 8 <= n {
        let h = _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i);
        _mm256_storeu_ps(dst.as_mut_ptr().add(i), _mm256_cvtph_ps(h));
        i += 8;
    }
    while i < n {
        let h = _mm_cvtsi32_si128(i32::from(*src.get_unchecked(i)));
        *dst.get_unchecked_mut(i) = _mm_cvtss_f32(_mm_cvtph_ps(h));
        i += 1;
    }
}

/// Q8_0 entry used by `ops::matvec_q8_0`. Returns `None` to let the caller run the classic
/// kernel (mode `Classic`, missing CPU features, or sizes that do not match exactly).
pub fn try_matvec_q8_0(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Option<Result<(), TernaryError>> {
    let mode = cpu_kernel_mode();
    q8_with_mode(mode, rows, cols, data, x, out)
}

/// Q8_0 matvec with an explicit mode (used by tests and benchmarks).
pub fn q8_with_mode(
    mode: CpuKernelMode,
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Option<Result<(), TernaryError>> {
    if mode == CpuKernelMode::Classic || !features_ok() {
        return None;
    }
    // SECURITY: exact size checks before any unsafe read (CWE-125 / CWE-787). On any
    // mismatch the classic path runs and reports the error with its own validator.
    if cols == 0 || cols % 32 != 0 || x.len() != cols || out.len() != rows {
        return None;
    }
    let row_bytes = (cols / 32).checked_mul(34)?;
    if rows.checked_mul(row_bytes)? != data.len() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: AVX2+FMA+F16C detected by `features_ok`; sizes checked above.
        unsafe {
            match mode {
                CpuKernelMode::Exact => q8_exact(rows, cols / 32, row_bytes, data, x, out),
                CpuKernelMode::Fast => q8_fast(rows, cols / 32, row_bytes, data, x, out),
                CpuKernelMode::Int8 => INT8_X.with(|buf| {
                    let mut b = buf.borrow_mut();
                    let (scales, quants) = &mut *b;
                    quantize_x_q8(x, scales, quants);
                    q8_int8(rows, cols / 32, row_bytes, data, scales, quants, out)
                }),
                CpuKernelMode::Classic => return None,
            }
        }
        Some(Ok(()))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (rows, data, x, out);
        None
    }
}

/// F16 entry used by `ops::matvec_f16`. Every non-classic mode uses the bit-identical
/// F16C kernel (the F16 path has no lossy variant).
pub fn try_matvec_f16(
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Option<Result<(), TernaryError>> {
    f16_with_mode(cpu_kernel_mode(), rows, cols, data, x, out)
}

/// F16 matvec with an explicit mode (tests and benchmarks).
pub fn f16_with_mode(
    mode: CpuKernelMode,
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Option<Result<(), TernaryError>> {
    if mode == CpuKernelMode::Classic || !features_ok() {
        return None;
    }
    // SECURITY: exact size checks before any unsafe read (CWE-125 / CWE-787).
    let row_bytes = cols.checked_mul(2)?;
    if cols == 0
        || x.len() != cols
        || out.len() != rows
        || rows.checked_mul(row_bytes)? != data.len()
    {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: features detected; sizes checked above.
        unsafe { f16_exact(rows, cols, row_bytes, data, x, out) };
        Some(Ok(()))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (rows, data, x, out);
        None
    }
}

/// Batched Q8_0: `outs[j] = W * xs[j]` for every item `j`, decoding each weight block once
/// for up to 8 items at a time (`RTM-6`, parallel prompts and batched prefill). For each item
/// the arithmetic is exactly the single-vector kernel of the same mode, so batched results
/// stay bit-identical to the one-token path. Returns `None` for `Classic`, missing CPU
/// features or any size mismatch (the caller then runs one matvec per item).
pub fn try_matmul_q8_0_multi(
    rows: usize,
    cols: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Option<Result<(), TernaryError>> {
    q8_multi_with_mode(cpu_kernel_mode(), rows, cols, data, xs, outs)
}

/// [`try_matmul_q8_0_multi`] with an explicit mode (tests and benchmarks).
pub fn q8_multi_with_mode(
    mode: CpuKernelMode,
    rows: usize,
    cols: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) -> Option<Result<(), TernaryError>> {
    if mode == CpuKernelMode::Classic || !features_ok() || xs.is_empty() {
        return None;
    }
    // SECURITY: exact size checks for every item before any unsafe read (CWE-125 / CWE-787).
    if cols == 0 || cols % 32 != 0 || xs.len() != outs.len() {
        return None;
    }
    if xs.iter().any(|x| x.len() != cols) || outs.iter().any(|o| o.len() != rows) {
        return None;
    }
    let row_bytes = (cols / 32).checked_mul(34)?;
    if rows.checked_mul(row_bytes)? != data.len() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let bpr = cols / 32;
        for (xg, og) in xs.chunks(MULTI).zip(outs.chunks_mut(MULTI)) {
            // SAFETY: features detected; every item's size checked above; groups hold <= MULTI items.
            unsafe {
                match mode {
                    CpuKernelMode::Exact => q8_exact_multi(rows, bpr, row_bytes, data, xg, og),
                    CpuKernelMode::Fast => q8_fast_multi(rows, bpr, row_bytes, data, xg, og),
                    CpuKernelMode::Int8 => INT8_MULTI.with(|buf| {
                        let mut b = buf.borrow_mut();
                        b.resize_with(xg.len(), Default::default);
                        for (x, (sc, q)) in xg.iter().zip(b.iter_mut()) {
                            quantize_x_q8(x, sc, q);
                        }
                        q8_int8_multi(rows, bpr, row_bytes, data, &b[..xg.len()], og)
                    }),
                    CpuKernelMode::Classic => return None,
                }
            }
        }
        Some(Ok(()))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (rows, data, xs, outs);
        None
    }
}

/// Items processed together per weight block (8 accumulators + 4 weight registers fit in the
/// 16 AVX2 registers).
const MULTI: usize = 8;

/// `exact` batched: per item the same instruction sequence as [`q8_exact`].
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,f16c")]
unsafe fn q8_exact_multi(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) {
    use std::arch::x86_64::*;
    let n = xs.len();
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = [0.0f32; MULTI];
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let d = half(blk);
            let q = blk.add(2);
            let mut w = [_mm256_setzero_ps(); 4];
            for (c, wc) in w.iter_mut().enumerate() {
                let q8 = _mm_loadl_epi64(q.add(c * 8) as *const __m128i);
                *wc = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
            }
            for j in 0..n {
                let xp = xs.get_unchecked(j).as_ptr().add(b * 32);
                let mut vacc = _mm256_setzero_ps();
                for (c, wc) in w.iter().enumerate() {
                    vacc = _mm256_add_ps(vacc, _mm256_mul_ps(*wc, _mm256_loadu_ps(xp.add(c * 8))));
                }
                row_acc[j] += hsum(vacc) * d;
            }
        }
        for j in 0..n {
            *outs.get_unchecked_mut(j).get_unchecked_mut(r) = row_acc[j];
        }
    }
}

/// `fast` batched: per item the same instruction sequence as [`q8_fast`].
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn q8_fast_multi(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) {
    use std::arch::x86_64::*;
    let n = xs.len();
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = [_mm256_setzero_ps(); MULTI];
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let d = _mm256_set1_ps(half(blk));
            let q = blk.add(2);
            let mut w = [_mm256_setzero_ps(); 4];
            for (c, wc) in w.iter_mut().enumerate() {
                let q8 = _mm_loadl_epi64(q.add(c * 8) as *const __m128i);
                *wc = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
            }
            for j in 0..n {
                let xp = xs.get_unchecked(j).as_ptr().add(b * 32);
                let mut v = _mm256_setzero_ps();
                for (c, wc) in w.iter().enumerate() {
                    v = _mm256_fmadd_ps(*wc, _mm256_loadu_ps(xp.add(c * 8)), v);
                }
                acc[j] = _mm256_fmadd_ps(v, d, acc[j]);
            }
        }
        for j in 0..n {
            *outs.get_unchecked_mut(j).get_unchecked_mut(r) = hsum(acc[j]);
        }
    }
}

/// `int8` batched: per item the same instruction sequence as [`q8_int8`].
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn q8_int8_multi(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xq: &[(Vec<f32>, Vec<i8>)],
    outs: &mut [&mut [f32]],
) {
    use std::arch::x86_64::*;
    let n = xq.len();
    let ones = _mm256_set1_epi16(1);
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = [_mm256_setzero_ps(); MULTI];
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let dw = half(blk);
            let w = _mm256_loadu_si256(blk.add(2) as *const __m256i);
            let aw = _mm256_sign_epi8(w, w);
            for j in 0..n {
                let (xs, q) = xq.get_unchecked(j);
                let d = _mm256_set1_ps(dw * *xs.get_unchecked(b));
                let a = _mm256_loadu_si256(q.as_ptr().add(b * 32) as *const __m256i);
                let p16 = _mm256_maddubs_epi16(aw, _mm256_sign_epi8(a, w));
                let p32 = _mm256_madd_epi16(p16, ones);
                acc[j] = _mm256_fmadd_ps(_mm256_cvtepi32_ps(p32), d, acc[j]);
            }
        }
        for j in 0..n {
            *outs.get_unchecked_mut(j).get_unchecked_mut(r) = hsum(acc[j]);
        }
    }
}

thread_local! {
    /// Per-thread int8 activation buffers: (per-32 scales, quantised values).
    static INT8_X: std::cell::RefCell<(Vec<f32>, Vec<i8>)> = const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
    /// Per-thread int8 activation buffers for the batched kernel (at most `MULTI` items).
    static INT8_MULTI: std::cell::RefCell<Vec<(Vec<f32>, Vec<i8>)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Quantises `x` to Q8 per 32 values (scale = max|x| / 127, round to nearest).
fn quantize_x_q8(x: &[f32], scales: &mut Vec<f32>, q: &mut Vec<i8>) {
    scales.clear();
    q.clear();
    for blk in x.chunks(32) {
        let amax = blk.iter().fold(0.0f32, |m, v| m.max(v.abs()));
        let d = amax / 127.0;
        let inv = if d > 0.0 { 1.0 / d } else { 0.0 };
        scales.push(d);
        // Non-finite activations become 0 here; the classic kernels would propagate NaN.
        // `int8` is opt-in and documented as lossy.
        q.extend(
            blk.iter()
                .map(|v| (v * inv).round().clamp(-127.0, 127.0) as i8),
        );
    }
}

/// Horizontal sum with the exact instruction sequence of `simd::hsum256_ps` (needed for
/// bit-identity in `exact` mode).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn hsum(v: std::arch::x86_64::__m256) -> f32 {
    crate::simd::hsum256_ps(v)
}

/// One f16 scale to f32 with F16C (exact conversion, same value as `ops::f16_to_f32` for
/// every non-NaN input; tested over all 65,536 bit patterns).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "f16c")]
#[inline]
unsafe fn half(p: *const u8) -> f32 {
    use std::arch::x86_64::*;
    let h = u16::from_le_bytes([*p, *p.add(1)]);
    _mm_cvtss_f32(_mm_cvtph_ps(_mm_cvtsi32_si128(i32::from(h))))
}

/// `exact` Q8_0: the classic AVX2 loop with the scale converted by F16C.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,f16c")]
unsafe fn q8_exact(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = 0.0f32;
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let d = half(blk);
            let q = blk.add(2);
            let xp = x.as_ptr().add(b * 32);
            let mut vacc = _mm256_setzero_ps();
            for chunk in 0..4 {
                let off = chunk * 8;
                let q8 = _mm_loadl_epi64(q.add(off) as *const __m128i);
                let qf = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
                let xf = _mm256_loadu_ps(xp.add(off));
                // Same mul-then-add order as the classic kernel (no FMA) for bit-identity.
                vacc = _mm256_add_ps(vacc, _mm256_mul_ps(qf, xf));
            }
            row_acc += hsum(vacc) * d;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// `fast` Q8_0: vector accumulation across blocks, one horizontal sum per row.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn q8_fast(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = _mm256_setzero_ps();
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let d = _mm256_set1_ps(half(blk));
            let q = blk.add(2);
            let xp = x.as_ptr().add(b * 32);
            let mut v = _mm256_setzero_ps();
            for c in 0..4 {
                let q8 = _mm_loadl_epi64(q.add(c * 8) as *const __m128i);
                let qf = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
                v = _mm256_fmadd_ps(qf, _mm256_loadu_ps(xp.add(c * 8)), v);
            }
            acc = _mm256_fmadd_ps(v, d, acc);
        }
        *out.get_unchecked_mut(r) = hsum(acc);
    }
}

/// `int8` Q8_0: integer dot products against Q8-quantised activations.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn q8_int8(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xs: &[f32],
    xq: &[i8],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    let ones = _mm256_set1_epi16(1);
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = _mm256_setzero_ps();
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let d = _mm256_set1_ps(half(blk) * *xs.get_unchecked(b));
            let w = _mm256_loadu_si256(blk.add(2) as *const __m256i);
            let a = _mm256_loadu_si256(xq.as_ptr().add(b * 32) as *const __m256i);
            // maddubs multiplies unsigned by signed: |w| * (a with the sign of w).
            let p16 = _mm256_maddubs_epi16(_mm256_sign_epi8(w, w), _mm256_sign_epi8(a, w));
            let p32 = _mm256_madd_epi16(p16, ones);
            acc = _mm256_fmadd_ps(_mm256_cvtepi32_ps(p32), d, acc);
        }
        *out.get_unchecked_mut(r) = hsum(acc);
    }
}

/// `exact` F16: the classic AVX2 loop with 8 halves converted at once by F16C
/// (`vcvtph2ps`), same lanes and same mul-then-add order, so bit-identical.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,f16c")]
unsafe fn f16_exact(
    rows: usize,
    cols: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    for r in 0..rows {
        let row = data.as_ptr().add(r * row_bytes);
        let mut vacc = _mm256_setzero_ps();
        let mut c = 0usize;
        while c + 8 <= cols {
            let h = _mm_loadu_si128(row.add(c * 2) as *const __m128i);
            let vw = _mm256_cvtph_ps(h);
            let vx = _mm256_loadu_ps(x.as_ptr().add(c));
            vacc = _mm256_add_ps(vacc, _mm256_mul_ps(vw, vx));
            c += 8;
        }
        let mut acc = hsum(vacc);
        while c < cols {
            acc += half(row.add(c * 2)) * *x.get_unchecked(c);
            c += 1;
        }
        *out.get_unchecked_mut(r) = acc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::{f16_to_f32, f32_to_f16};
    use crate::simd::{matvec_f16_dispatch, matvec_q8_0_dispatch};

    fn rng(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    fn q8_data(rows: usize, cols: usize, seed: &mut u64) -> Vec<u8> {
        let mut d = Vec::new();
        for _ in 0..rows * cols / 32 {
            let s = 0.001 + (rng(seed) % 1000) as f32 * 1e-5;
            d.extend_from_slice(&f32_to_f16(s).to_le_bytes());
            for _ in 0..32 {
                d.push((rng(seed) % 256) as u8);
            }
        }
        d
    }

    fn xs(n: usize, seed: &mut u64) -> Vec<f32> {
        (0..n)
            .map(|_| ((rng(seed) % 20001) as f32 - 10000.0) / 7000.0)
            .collect()
    }

    #[test]
    fn f16c_half_matches_software_for_all_non_nan_bits() {
        if !features_ok() {
            return;
        }
        for h in 0..=u16::MAX {
            let sw = f16_to_f32(h);
            if sw.is_nan() {
                continue;
            }
            let b = h.to_le_bytes();
            // SAFETY: F16C detected; 2-byte buffer.
            let hw = unsafe { half(b.as_ptr()) };
            assert_eq!(sw.to_bits(), hw.to_bits(), "half {h:#06x}");
        }
    }

    #[test]
    fn exact_q8_is_bit_identical_to_classic() {
        if !features_ok() {
            return;
        }
        let mut seed = 0x1234_5678_9abc_def1;
        for &(rows, cols) in &[(1, 32), (7, 64), (33, 896), (64, 3072)] {
            let d = q8_data(rows, cols, &mut seed);
            let x = xs(cols, &mut seed);
            let mut a = vec![0f32; rows];
            let mut b = vec![0f32; rows];
            matvec_q8_0_dispatch(rows, cols, &d, &x, &mut a).unwrap();
            q8_with_mode(CpuKernelMode::Exact, rows, cols, &d, &x, &mut b)
                .unwrap()
                .unwrap();
            let ai: Vec<u32> = a.iter().map(|v| v.to_bits()).collect();
            let bi: Vec<u32> = b.iter().map(|v| v.to_bits()).collect();
            assert_eq!(ai, bi, "{rows}x{cols}");
        }
    }

    #[test]
    fn exact_f16_is_bit_identical_to_classic() {
        if !features_ok() {
            return;
        }
        let mut seed = 0x0fed_cba9_8765_4321;
        for &(rows, cols) in &[(1, 8), (5, 13), (17, 576), (40, 1536)] {
            let d: Vec<u8> = (0..rows * cols)
                .flat_map(|_| {
                    f32_to_f16(((rng(&mut seed) % 2001) as f32 - 1000.0) / 3000.0).to_le_bytes()
                })
                .collect();
            let x = xs(cols, &mut seed);
            let mut a = vec![0f32; rows];
            let mut b = vec![0f32; rows];
            matvec_f16_dispatch(rows, cols, &d, &x, &mut a).unwrap();
            f16_with_mode(CpuKernelMode::Exact, rows, cols, &d, &x, &mut b)
                .unwrap()
                .unwrap();
            let ai: Vec<u32> = a.iter().map(|v| v.to_bits()).collect();
            let bi: Vec<u32> = b.iter().map(|v| v.to_bits()).collect();
            assert_eq!(ai, bi, "{rows}x{cols}");
        }
    }

    /// `fast` and `int8` against an f64 reference: max deviation over the RMS of outputs.
    #[test]
    fn fast_and_int8_stay_close_to_reference() {
        if !features_ok() {
            return;
        }
        let mut seed = 0x5555_aaaa_1234_9876;
        let (rows, cols) = (64, 2048);
        let d = q8_data(rows, cols, &mut seed);
        let x = xs(cols, &mut seed);
        let reference: Vec<f64> = (0..rows)
            .map(|r| {
                (0..cols / 32)
                    .map(|b| {
                        let o = (r * cols / 32 + b) * 34;
                        let s = f16_to_f32(u16::from_le_bytes([d[o], d[o + 1]])) as f64;
                        (0..32)
                            .map(|j| s * (d[o + 2 + j] as i8 as f64) * x[b * 32 + j] as f64)
                            .sum::<f64>()
                    })
                    .sum()
            })
            .collect();
        let rms = (reference.iter().map(|v| v * v).sum::<f64>() / rows as f64).sqrt();
        for (mode, tol) in [(CpuKernelMode::Fast, 1e-5), (CpuKernelMode::Int8, 3e-2)] {
            let mut o = vec![0f32; rows];
            q8_with_mode(mode, rows, cols, &d, &x, &mut o)
                .unwrap()
                .unwrap();
            let err = o
                .iter()
                .zip(&reference)
                .map(|(a, b)| (*a as f64 - b).abs())
                .fold(0.0, f64::max)
                / rms;
            assert!(err < tol, "{mode:?} err {err}");
        }
    }

    /// The batched kernel must equal the single-vector kernel of the same mode, bit for bit,
    /// for batch sizes that do and do not divide the group size.
    #[test]
    fn multi_equals_single_bit_for_bit_in_every_mode() {
        if !features_ok() {
            return;
        }
        let mut seed = 0x0bad_f00d_dead_beef;
        let (rows, cols) = (21, 640);
        let d = q8_data(rows, cols, &mut seed);
        for n in [1usize, 3, 8, 11] {
            let inputs: Vec<Vec<f32>> = (0..n).map(|_| xs(cols, &mut seed)).collect();
            let refs: Vec<&[f32]> = inputs.iter().map(|v| v.as_slice()).collect();
            for mode in [
                CpuKernelMode::Exact,
                CpuKernelMode::Fast,
                CpuKernelMode::Int8,
            ] {
                let mut multi: Vec<Vec<f32>> = (0..n).map(|_| vec![0f32; rows]).collect();
                {
                    let mut slices: Vec<&mut [f32]> =
                        multi.iter_mut().map(|v| v.as_mut_slice()).collect();
                    q8_multi_with_mode(mode, rows, cols, &d, &refs, &mut slices)
                        .unwrap()
                        .unwrap();
                }
                for (x, got) in inputs.iter().zip(&multi) {
                    let mut one = vec![0f32; rows];
                    q8_with_mode(mode, rows, cols, &d, x, &mut one)
                        .unwrap()
                        .unwrap();
                    let a: Vec<u32> = one.iter().map(|v| v.to_bits()).collect();
                    let b: Vec<u32> = got.iter().map(|v| v.to_bits()).collect();
                    assert_eq!(a, b, "{mode:?} n={n}");
                }
            }
        }
    }

    #[test]
    fn size_mismatch_falls_back_to_classic() {
        let d = vec![0u8; 34];
        let x = vec![0f32; 32];
        let mut o = vec![0f32; 2];
        assert!(q8_with_mode(CpuKernelMode::Exact, 2, 32, &d, &x, &mut o).is_none());
        assert!(q8_with_mode(CpuKernelMode::Classic, 1, 32, &d, &x, &mut o[..1]).is_none());
    }

    #[test]
    fn mode_names_parse() {
        assert_eq!(CpuKernelMode::parse("FAST"), Some(CpuKernelMode::Fast));
        assert_eq!(CpuKernelMode::parse(""), Some(CpuKernelMode::Exact));
        assert_eq!(CpuKernelMode::parse("bogus"), None);
    }
}
