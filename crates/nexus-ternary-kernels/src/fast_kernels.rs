// =============================================================================
// Security references in this file: CWE-125, CWE-787, CWE-20, CWE-400, NIST SP 800-218 PW.4, CWE-117, CWE-770 (cited in the comments below).
//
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
//            int16   - whole-number dot products on activations rounded to 16 bits per 256 values, for
//                      Q8_0 here and for Q4_K, Q5_K and Q6_K in the engine (`panel_int16.rs`, BML-13).
//                      Faster than `int8` in the lab and off by about 0.003 % of RMS (opt-in).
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

use crate::panel::{PanelKind, PANEL_MAX};
use crate::panel_int16::Int16Panel;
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
    /// Whole-number arithmetic on 16-bit activations, see `panel_int16.rs` (lossy, far less than half precision).
    Int16,
}

impl CpuKernelMode {
    /// Parses a mode name; `None` for unknown names.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "classic" => Some(Self::Classic),
            "exact" | "" => Some(Self::Exact),
            "fast" => Some(Self::Fast),
            "int8" => Some(Self::Int8),
            "int16" => Some(Self::Int16),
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
            Self::Int16 => "int16",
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
        // CAP-436: a failed mount probe disables these kernels too.
        crate::mount_probe::avx2_trusted()
            && std::arch::is_x86_feature_detected!("fma")
            && std::arch::is_x86_feature_detected!("f16c")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// True when AVX-VNNI (`vpdpbusd` on 256-bit YMM registers) is available alongside AVX2/FMA/F16C.
pub fn has_avx_vnni() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        features_ok() && std::arch::is_x86_feature_detected!("avxvnni")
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
        if crate::mount_probe::simd_trusted()
            && std::arch::is_x86_feature_detected!("avx")
            && std::arch::is_x86_feature_detected!("f16c")
        {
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
    if cols == 0 || !cols.is_multiple_of(32) || x.len() != cols || out.len() != rows {
        return None;
    }
    let row_bytes = (cols / 32).checked_mul(34)?;
    if rows.checked_mul(row_bytes)? != data.len() {
        return None;
    }
    // BML-13: its own checks run again inside; `None` (no panel) falls back to the classic kernel like the other modes.
    if mode == CpuKernelMode::Int16 {
        return Int16Panel::new(&[x]).map(|p| p.matvec(PanelKind::Q8, rows, data, &mut [out]));
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: AVX2+FMA+F16C detected by `features_ok`; sizes checked above.
        unsafe {
            match mode {
                CpuKernelMode::Exact if exact_hsum() == ExactHsum::Rows => {
                    q8_exact_t(rows, cols / 32, row_bytes, data, x, out)
                }
                CpuKernelMode::Exact if exact_hsum() == ExactHsum::Blocks => {
                    q8_exact_tb(rows, cols / 32, row_bytes, data, x, out)
                }
                CpuKernelMode::Exact => q8_exact(rows, cols / 32, row_bytes, data, x, out),
                CpuKernelMode::Fast => q8_fast(rows, cols / 32, row_bytes, data, x, out),
                CpuKernelMode::Int8 => INT8_X.with(|buf| {
                    let mut b = buf.borrow_mut();
                    let (scales, quants) = &mut *b;
                    quantize_x_q8(x, scales, quants);
                    if has_avx_vnni() {
                        q8_int8_vnni(rows, cols / 32, row_bytes, data, scales, quants, out)
                    } else {
                        q8_int8(rows, cols / 32, row_bytes, data, scales, quants, out)
                    }
                }),
                CpuKernelMode::Classic | CpuKernelMode::Int16 => return None,
            }
        }
        Some(Ok(()))
    }
    #[cfg(target_arch = "aarch64")]
    {
        if mode == CpuKernelMode::Int8 && crate::simd::has_neon() {
            INT8_X.with(|buf| {
                let mut b = buf.borrow_mut();
                let (scales, quants) = &mut *b;
                quantize_x_q8(x, scales, quants);
                unsafe { q8_int8_neon(rows, cols / 32, row_bytes, data, scales, quants, out) };
            });
            return Some(Ok(()));
        }
        None
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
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
    if cols == 0 || !cols.is_multiple_of(32) || xs.len() != outs.len() {
        return None;
    }
    if xs.iter().any(|x| x.len() != cols) || outs.iter().any(|o| o.len() != rows) {
        return None;
    }
    let row_bytes = (cols / 32).checked_mul(34)?;
    if rows.checked_mul(row_bytes)? != data.len() {
        return None;
    }
    // BML-13: the engine builds its panels once per product; this is the path of every other caller.
    if mode == CpuKernelMode::Int16 {
        for (xg, og) in xs.chunks(PANEL_MAX).zip(outs.chunks_mut(PANEL_MAX)) {
            if let Err(e) = Int16Panel::new(xg)?.matvec(PanelKind::Q8, rows, data, og) {
                return Some(Err(e));
            }
        }
        return Some(Ok(()));
    }
    #[cfg(target_arch = "x86_64")]
    {
        let bpr = cols / 32;
        for (xg, og) in xs.chunks(MULTI).zip(outs.chunks_mut(MULTI)) {
            // SAFETY: features detected; every item's size checked above; groups hold <= MULTI items.
            unsafe {
                match mode {
                    CpuKernelMode::Exact if transposed_hsum() => {
                        q8_exact_multi_t(rows, bpr, row_bytes, data, xg, og)
                    }
                    CpuKernelMode::Exact => q8_exact_multi(rows, bpr, row_bytes, data, xg, og),
                    CpuKernelMode::Fast => q8_fast_multi(rows, bpr, row_bytes, data, xg, og),
                    CpuKernelMode::Int8 => INT8_MULTI.with(|buf| {
                        let mut b = buf.borrow_mut();
                        b.resize_with(xg.len(), Default::default);
                        for (x, (sc, q)) in xg.iter().zip(b.iter_mut()) {
                            quantize_x_q8(x, sc, q);
                        }
                        if has_avx_vnni() {
                            q8_int8_vnni_multi(rows, bpr, row_bytes, data, &b[..xg.len()], og)
                        } else {
                            q8_int8_multi(rows, bpr, row_bytes, data, &b[..xg.len()], og)
                        }
                    }),
                    CpuKernelMode::Classic | CpuKernelMode::Int16 => return None,
                }
            }
        }
        Some(Ok(()))
    }
    #[cfg(target_arch = "aarch64")]
    {
        if mode == CpuKernelMode::Int8 && crate::simd::has_neon() {
            let bpr = cols / 32;
            let row_bytes = bpr * 34;
            for (xg, og) in xs.chunks(MULTI).zip(outs.chunks_mut(MULTI)) {
                INT8_MULTI.with(|buf| {
                    let mut b = buf.borrow_mut();
                    b.resize_with(xg.len(), Default::default);
                    for (x, (sc, q)) in xg.iter().zip(b.iter_mut()) {
                        quantize_x_q8(x, sc, q);
                    }
                    unsafe { q8_int8_neon_multi(rows, bpr, row_bytes, data, &b[..xg.len()], og) };
                });
            }
            return Some(Ok(()));
        }
        None
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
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

/// PRC-44: AVX-VNNI (`vpdpbusd`) single-input Q8_0 int8 dot product, replacing `maddubs_epi16 + madd_epi16` with
/// one `_mm256_dpbusd_avx_epi32` instruction per 32-weight block.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,avxvnni,fma,f16c")]
unsafe fn q8_int8_vnni(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xs: &[f32],
    xq: &[i8],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    let zero = _mm256_setzero_si256();
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = _mm256_setzero_ps();
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let d = _mm256_set1_ps(half(blk) * *xs.get_unchecked(b));
            let w = _mm256_loadu_si256(blk.add(2) as *const __m256i);
            let a = _mm256_loadu_si256(xq.as_ptr().add(b * 32) as *const __m256i);
            let p32 = _mm256_dpbusd_avx_epi32(zero, _mm256_sign_epi8(w, w), _mm256_sign_epi8(a, w));
            acc = _mm256_fmadd_ps(_mm256_cvtepi32_ps(p32), d, acc);
        }
        *out.get_unchecked_mut(r) = hsum(acc);
    }
}

/// PRC-44: AVX-VNNI (`vpdpbusd`) batched Q8_0 int8 kernel for up to `MULTI` inputs.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,avxvnni,fma,f16c")]
unsafe fn q8_int8_vnni_multi(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xq: &[(Vec<f32>, Vec<i8>)],
    outs: &mut [&mut [f32]],
) {
    use std::arch::x86_64::*;
    let n = xq.len();
    let zero = _mm256_setzero_si256();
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
                let p32 = _mm256_dpbusd_avx_epi32(zero, aw, _mm256_sign_epi8(a, w));
                acc[j] = _mm256_fmadd_ps(_mm256_cvtepi32_ps(p32), d, acc[j]);
            }
        }
        for j in 0..n {
            *outs.get_unchecked_mut(j).get_unchecked_mut(r) = hsum(acc[j]);
        }
    }
}

/// PRC-44: AArch64 NEON Q8_0 int8 block dot product (32 `i8` weights * 32 `i8` activations).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_dot32_s8(w_ptr: *const i8, a_ptr: *const i8) -> i32 {
    use std::arch::aarch64::*;
    let w0 = vld1q_s8(w_ptr);
    let w1 = vld1q_s8(w_ptr.add(16));
    let a0 = vld1q_s8(a_ptr);
    let a1 = vld1q_s8(a_ptr.add(16));
    let p0 = vmlal_high_s8(vmull_s8(vget_low_s8(w0), vget_low_s8(a0)), w0, a0);
    let p1 = vmlal_high_s8(vmull_s8(vget_low_s8(w1), vget_low_s8(a1)), w1, a1);
    vaddvq_s32(vaddq_s32(vpaddlq_s16(p0), vpaddlq_s16(p1)))
}

/// PRC-44: AArch64 NEON single-input Q8_0 int8 kernel.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn q8_int8_neon(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xs: &[f32],
    xq: &[i8],
    out: &mut [f32],
) {
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = 0.0f32;
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let dw = crate::ops::f16_to_f32(u16::from_le_bytes([*blk, *blk.add(1)]));
            let isum = neon_dot32_s8(blk.add(2) as *const i8, xq.as_ptr().add(b * 32));
            acc += (dw * *xs.get_unchecked(b)) * (isum as f32);
        }
        *out.get_unchecked_mut(r) = acc;
    }
}

/// PRC-44: AArch64 NEON batched Q8_0 int8 kernel.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn q8_int8_neon_multi(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xq: &[(Vec<f32>, Vec<i8>)],
    outs: &mut [&mut [f32]],
) {
    let n = xq.len();
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = [0.0f32; MULTI];
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let dw = crate::ops::f16_to_f32(u16::from_le_bytes([*blk, *blk.add(1)]));
            let w_ptr = blk.add(2) as *const i8;
            for j in 0..n {
                let (xs, q) = xq.get_unchecked(j);
                let isum = neon_dot32_s8(w_ptr, q.as_ptr().add(b * 32));
                acc[j] += (dw * *xs.get_unchecked(b)) * (isum as f32);
            }
        }
        for j in 0..n {
            *outs.get_unchecked_mut(j).get_unchecked_mut(r) = acc[j];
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

/// How the `exact` Q8_0 kernels form their horizontal sums (`NEXUS_EXACT_TRANSPOSED_HSUM`).
/// Every variant gives the same bits; the choice only changes speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExactHsum {
    /// `0`: one horizontal sum per block, row by row (the original `exact`).
    Off,
    /// Default: batched kernel sums 8 items at once; single-vector kernel sums 8 blocks of the
    /// same row at once (reads each row in order, which suits hardware prefetch).
    Blocks,
    /// `rows`: as `Blocks`, but the single-vector kernel sums 8 rows at once (8 read streams).
    Rows,
}

/// The process-wide [`ExactHsum`] variant (read once).
/// SECURITY: the value is matched against a fixed allow-list; nothing is echoed (CWE-20, CWE-117).
pub fn exact_hsum() -> ExactHsum {
    static V: OnceLock<ExactHsum> = OnceLock::new();
    *V.get_or_init(|| {
        match std::env::var("NEXUS_EXACT_TRANSPOSED_HSUM")
            .as_deref()
            .map(str::trim)
        {
            Ok("0") => ExactHsum::Off,
            Ok("rows") => ExactHsum::Rows,
            // RTM-2: time the variants once on this machine and keep the fastest.
            Ok("auto") if features_ok() => {
                let c = calibrate_exact_hsum(default_calibration_threads(), 64);
                eprintln!(
                    "[nexus-kernels] exact decode auto pick: {} (0 {:.2} ms, 1 {:.2} ms, rows {:.2} ms)",
                    c.choice.as_str(),
                    c.ms_off,
                    c.ms_blocks,
                    c.ms_rows
                );
                c.choice
            }
            _ => ExactHsum::Blocks,
        }
    })
}

impl ExactHsum {
    /// The `NEXUS_EXACT_TRANSPOSED_HSUM` value that selects this variant.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "0",
            Self::Blocks => "1",
            Self::Rows => "rows",
        }
    }
}

/// Result of [`calibrate_exact_hsum`]: median wall time of one full matvec per variant.
#[derive(Debug, Clone, Copy)]
pub struct HsumCalibration {
    /// Fastest variant; anything less than 15 % faster than the default `Blocks` counts as a tie
    /// (the PC pass 2026-12-07 saw the three variants within 6 % on a memory-bound machine, which is noise).
    pub choice: ExactHsum,
    /// Median ms per matvec with per-block sums (`0`).
    pub ms_off: f64,
    /// Median ms per matvec with 8 blocks per sum (`1`).
    pub ms_blocks: f64,
    /// Median ms per matvec with 8 rows per sum (`rows`).
    pub ms_rows: f64,
    /// Threads used (rows split evenly, like the engine's matvec shards).
    pub threads: usize,
    /// Size of the synthetic Q8_0 matrix in MiB.
    pub mib: usize,
}

/// Threads for calibration: the engine's default matvec width, min(available cores, 8).
pub fn default_calibration_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, 8)
}

/// RTM-2 per-machine pick: times the three single-vector `exact` Q8_0 variants on a synthetic
/// Q8_0 matrix of `mib` MiB (larger than most L3 caches, so the timing is memory-bound like
/// real decode), with rows split over `threads` threads. Rounds alternate the variants and the
/// median of 7 is kept. All variants give the same bits, so the choice only affects speed.
///
/// Without AVX2/FMA/F16C it returns `Blocks` with zero timings (the variants are not used).
///
/// Security: `mib` is clamped to 8..=256 and `threads` to 1..=64, so the call cannot allocate
/// more than 256 MiB or spawn unbounded threads (CWE-400, CWE-770). The matrix content is
/// generated locally; no input crosses a trust boundary.
pub fn calibrate_exact_hsum(threads: usize, mib: usize) -> HsumCalibration {
    let threads = threads.clamp(1, 64);
    let mib = mib.clamp(8, 256);
    let mut out = HsumCalibration {
        choice: ExactHsum::Blocks,
        ms_off: 0.0,
        ms_blocks: 0.0,
        ms_rows: 0.0,
        threads,
        mib,
    };
    if !features_ok() {
        return out;
    }
    #[cfg(target_arch = "x86_64")]
    {
        const COLS: usize = 4096;
        let bpr = COLS / 32;
        let row_bytes = bpr * 34;
        // Rows rounded to a multiple of 8 * threads so every shard is whole groups of 8.
        let unit = 8 * threads;
        let rows = ((mib << 20) / row_bytes / unit).max(1) * unit;
        let mut data = vec![0u8; rows * row_bytes];
        // Deterministic xorshift fill; scales kept small and finite (f16 0x2000..0x23ff).
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        for blk in data.as_chunks_mut::<34>().0 {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            let d = 0x2000u16 | (st as u16 & 0x03ff);
            blk[..2].copy_from_slice(&d.to_le_bytes());
            for (i, q) in blk[2..].iter_mut().enumerate() {
                *q = (st >> (i % 8 * 8)) as u8;
            }
        }
        let x: Vec<f32> = (0..COLS)
            .map(|i| ((i * 37 % 101) as f32 - 50.0) * 0.01)
            .collect();
        let mut y = vec![0f32; rows];
        let per = rows / threads;
        let run = |v: ExactHsum, y: &mut [f32]| -> f64 {
            let t0 = std::time::Instant::now();
            std::thread::scope(|sc| {
                for (k, ys) in y.chunks_mut(per).enumerate() {
                    let d = &data[k * per * row_bytes..(k + 1) * per * row_bytes];
                    let x = &x;
                    sc.spawn(move || {
                        // SECURITY: d.len() == per * row_bytes, x.len() == bpr * 32 and
                        // ys.len() == per by construction; features checked above.
                        unsafe {
                            match v {
                                ExactHsum::Off => q8_exact(per, bpr, row_bytes, d, x, ys),
                                ExactHsum::Blocks => q8_exact_tb(per, bpr, row_bytes, d, x, ys),
                                ExactHsum::Rows => q8_exact_t(per, bpr, row_bytes, d, x, ys),
                            }
                        }
                    });
                }
            });
            t0.elapsed().as_secs_f64() * 1e3
        };
        let vs = [ExactHsum::Off, ExactHsum::Blocks, ExactHsum::Rows];
        // One warm-up pass each (page faults, frequency ramp), then 7 alternating rounds.
        for v in vs {
            run(v, &mut y);
        }
        let mut t = [[0f64; 7]; 3];
        for r in 0..7 {
            for (i, v) in vs.iter().enumerate() {
                t[i][r] = run(*v, &mut y);
            }
        }
        let med = |a: &mut [f64; 7]| {
            a.sort_by(|p, q| p.total_cmp(q));
            a[3]
        };
        out.ms_off = med(&mut t[0]);
        out.ms_blocks = med(&mut t[1]);
        out.ms_rows = med(&mut t[2]);
        // Keep the default unless another variant is at least 15 % faster (noise guard; memory-bound
        // machines measure all variants within a few percent, the cloud VM showed a 30-40 % lead).
        let best = out.ms_off.min(out.ms_rows);
        if best < out.ms_blocks * 0.85 {
            out.choice = if out.ms_rows <= out.ms_off {
                ExactHsum::Rows
            } else {
                ExactHsum::Off
            };
        }
    }
    out
}

/// True unless `NEXUS_EXACT_TRANSPOSED_HSUM=0` (batched kernel uses the 8-item sums).
pub fn transposed_hsum() -> bool {
    exact_hsum() != ExactHsum::Off
}

/// Eight horizontal sums at once: lane `i` of the result is `hsum256_ps(v[i])` bit for bit.
///
/// `hsum256_ps` adds `((v0+v4)+(v1+v5)) + ((v2+v6)+(v3+v7))`. Here `permute2f128` + add forms
/// the same `v_k + v_(k+4)` pairs, and two `hadd` rounds form the same pair sums and then the
/// same final sum (float addition is commutative, so `a+b` and `b+a` give equal bits).
/// Result lane order: `[v0, v1, v2, v3, v4, v5, v6, v7]` sums.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
#[inline]
pub(crate) unsafe fn hsum8(v: &[std::arch::x86_64::__m256; 8]) -> std::arch::x86_64::__m256 {
    use std::arch::x86_64::*;
    // Pair vector k (low 128 bits of the result) with vector k+4 (high 128 bits).
    let t0 = _mm256_add_ps(
        _mm256_permute2f128_ps(v[0], v[4], 0x20),
        _mm256_permute2f128_ps(v[0], v[4], 0x31),
    );
    let t1 = _mm256_add_ps(
        _mm256_permute2f128_ps(v[1], v[5], 0x20),
        _mm256_permute2f128_ps(v[1], v[5], 0x31),
    );
    let t2 = _mm256_add_ps(
        _mm256_permute2f128_ps(v[2], v[6], 0x20),
        _mm256_permute2f128_ps(v[2], v[6], 0x31),
    );
    let t3 = _mm256_add_ps(
        _mm256_permute2f128_ps(v[3], v[7], 0x20),
        _mm256_permute2f128_ps(v[3], v[7], 0x31),
    );
    // Per 128-bit half: [a0+a1, a2+a3, b0+b1, b2+b3].
    let u0 = _mm256_hadd_ps(t0, t1);
    let u1 = _mm256_hadd_ps(t2, t3);
    // Per half: [(a0+a1)+(a2+a3), b.., c.., d..] -> lanes [v0, v1, v2, v3 | v4, v5, v6, v7].
    _mm256_hadd_ps(u0, u1)
}

/// `exact` Q8_0, eight rows at a time with [`hsum8`]: each lane is one row and follows the same
/// per-block `row_acc += hsum(block) * d` sequence as [`q8_exact`], so results are bit-identical.
/// Rows left over (fewer than 8) use [`q8_exact`].
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn q8_exact_t(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    let full = rows / 8 * 8;
    let mut r0 = 0;
    while r0 < full {
        let mut acc = _mm256_setzero_ps();
        for b in 0..bpr {
            let xp = x.as_ptr().add(b * 32);
            let xv = [
                _mm256_loadu_ps(xp),
                _mm256_loadu_ps(xp.add(8)),
                _mm256_loadu_ps(xp.add(16)),
                _mm256_loadu_ps(xp.add(24)),
            ];
            let mut v = [_mm256_setzero_ps(); 8];
            let mut d = [0.0f32; 8];
            for (i, vi) in v.iter_mut().enumerate() {
                // SECURITY: r0 + i < rows and b < bpr; the caller checked data.len() == rows * row_bytes.
                let blk = data.as_ptr().add((r0 + i) * row_bytes + b * 34);
                d[i] = half(blk);
                let q = blk.add(2);
                let mut vacc = _mm256_setzero_ps();
                for (c, xc) in xv.iter().enumerate() {
                    let q8 = _mm_loadl_epi64(q.add(c * 8) as *const __m128i);
                    let qf = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
                    // Same mul-then-add order as the classic kernel (no FMA) for bit-identity.
                    vacc = _mm256_add_ps(vacc, _mm256_mul_ps(qf, *xc));
                }
                *vi = vacc;
            }
            // Vector mul then add (no FMA) = the scalar `row_acc += hsum * d` per lane.
            acc = _mm256_add_ps(acc, _mm256_mul_ps(hsum8(&v), _mm256_loadu_ps(d.as_ptr())));
        }
        _mm256_storeu_ps(out.as_mut_ptr().add(r0), acc);
        r0 += 8;
    }
    if full < rows {
        q8_exact(
            rows - full,
            bpr,
            row_bytes,
            &data[full * row_bytes..],
            x,
            &mut out[full..],
        );
    }
}

/// `exact` Q8_0, one row at a time, 8 blocks of that row per [`hsum8`] call. The 8 block
/// products `hsum(block) * d` are formed in one vector multiply and then added to the row sum
/// one by one in block order, the same sequence as [`q8_exact`], so results are bit-identical.
/// Each row is read front to back (one memory stream). Blocks left over (fewer than 8) use the
/// per-block sum.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn q8_exact_tb(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) {
    use std::arch::x86_64::*;
    let full = bpr / 8 * 8;
    for r in 0..rows {
        // SECURITY: r < rows and every block index < bpr; the caller checked
        // data.len() == rows * row_bytes and x.len() == bpr * 32 (CWE-125).
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut row_acc = 0.0f32;
        let mut b0 = 0;
        while b0 < full {
            let mut v = [_mm256_setzero_ps(); 8];
            let mut d = [0.0f32; 8];
            for (i, vi) in v.iter_mut().enumerate() {
                let b = b0 + i;
                let blk = row_ptr.add(b * 34);
                d[i] = half(blk);
                let q = blk.add(2);
                let xp = x.as_ptr().add(b * 32);
                let mut vacc = _mm256_setzero_ps();
                for c in 0..4 {
                    let q8 = _mm_loadl_epi64(q.add(c * 8) as *const __m128i);
                    let qf = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
                    // Same mul-then-add order as the classic kernel (no FMA) for bit-identity.
                    vacc = _mm256_add_ps(vacc, _mm256_mul_ps(qf, _mm256_loadu_ps(xp.add(c * 8))));
                }
                *vi = vacc;
            }
            let mut p = [0.0f32; 8];
            _mm256_storeu_ps(
                p.as_mut_ptr(),
                _mm256_mul_ps(hsum8(&v), _mm256_loadu_ps(d.as_ptr())),
            );
            // Sequential adds in block order keep the scalar kernel's rounding exactly.
            for pi in p {
                row_acc += pi;
            }
            b0 += 8;
        }
        for b in full..bpr {
            let blk = row_ptr.add(b * 34);
            let d = half(blk);
            let q = blk.add(2);
            let xp = x.as_ptr().add(b * 32);
            let mut vacc = _mm256_setzero_ps();
            for c in 0..4 {
                let q8 = _mm_loadl_epi64(q.add(c * 8) as *const __m128i);
                let qf = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
                vacc = _mm256_add_ps(vacc, _mm256_mul_ps(qf, _mm256_loadu_ps(xp.add(c * 8))));
            }
            row_acc += hsum(vacc) * d;
        }
        *out.get_unchecked_mut(r) = row_acc;
    }
}

/// `exact` batched, eight items at a time with [`hsum8`]: lane `j` is item `j` and follows the
/// same sequence as [`q8_exact`], so each item is bit-identical to the single-vector kernel.
/// Unused lanes (fewer than 8 items) sum zeros and are discarded.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma,f16c")]
unsafe fn q8_exact_multi_t(
    rows: usize,
    bpr: usize,
    row_bytes: usize,
    data: &[u8],
    xs: &[&[f32]],
    outs: &mut [&mut [f32]],
) {
    use std::arch::x86_64::*;
    let n = xs.len();
    debug_assert!(n <= MULTI);
    for r in 0..rows {
        let row_ptr = data.as_ptr().add(r * row_bytes);
        let mut acc = _mm256_setzero_ps();
        for b in 0..bpr {
            let blk = row_ptr.add(b * 34);
            let d = _mm256_set1_ps(half(blk));
            let q = blk.add(2);
            let mut w = [_mm256_setzero_ps(); 4];
            for (c, wc) in w.iter_mut().enumerate() {
                let q8 = _mm_loadl_epi64(q.add(c * 8) as *const __m128i);
                *wc = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
            }
            let mut v = [_mm256_setzero_ps(); 8];
            for (j, vj) in v.iter_mut().enumerate().take(n) {
                let xp = xs.get_unchecked(j).as_ptr().add(b * 32);
                let mut vacc = _mm256_setzero_ps();
                for (c, wc) in w.iter().enumerate() {
                    vacc = _mm256_add_ps(vacc, _mm256_mul_ps(*wc, _mm256_loadu_ps(xp.add(c * 8))));
                }
                *vj = vacc;
            }
            acc = _mm256_add_ps(acc, _mm256_mul_ps(hsum8(&v), d));
        }
        let mut lanes = [0.0f32; 8];
        _mm256_storeu_ps(lanes.as_mut_ptr(), acc);
        for (j, lane) in lanes.iter().enumerate().take(n) {
            *outs.get_unchecked_mut(j).get_unchecked_mut(r) = *lane;
        }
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

// The tests call the x86 kernels directly; on other targets the module has nothing to test.
#[cfg(all(test, target_arch = "x86_64"))]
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

    /// RTM-6: the transposed 8-way hsum kernels give the same bits as the per-row / per-item
    /// `exact` kernels, for row counts with and without a tail, 1..=8 items, and inputs with a
    /// wide range of magnitudes and signs (where a different add order would show).
    #[test]
    fn calibration_is_bounded_and_picks_a_variant() {
        let c = calibrate_exact_hsum(2, 8);
        assert_eq!(c.mib, 8);
        assert_eq!(c.threads, 2);
        if features_ok() {
            assert!(c.ms_off > 0.0 && c.ms_blocks > 0.0 && c.ms_rows > 0.0);
        }
        // Clamps: absurd inputs stay within the documented bounds.
        let c = calibrate_exact_hsum(0, 0);
        assert_eq!((c.threads, c.mib), (1, 8));
    }

    #[test]
    fn transposed_hsum_is_bit_identical() {
        if !features_ok() {
            return;
        }
        let mut seed = 0x0bad_cafe_f00d_1234;
        for &(rows, cols) in &[
            (1, 32),
            (8, 32),
            (9, 96),
            (31, 256),
            (64, 896),
            (130, 1024),
            (3, 288),
            (5, 544),
        ] {
            let d = q8_data(rows, cols, &mut seed);
            let bpr = cols / 32;
            let rb = bpr * 34;
            let inputs: Vec<Vec<f32>> = (0..8)
                .map(|_| {
                    (0..cols)
                        .map(|_| {
                            let m = (rng(&mut seed) % 2001) as f32 / 1000.0 - 1.0;
                            let e = (rng(&mut seed) % 13) as i32 - 6;
                            m * 10f32.powi(e)
                        })
                        .collect()
                })
                .collect();
            let mut a = vec![0f32; rows];
            let mut b = vec![0f32; rows];
            unsafe {
                q8_exact(rows, bpr, rb, &d, &inputs[0], &mut a);
                q8_exact_t(rows, bpr, rb, &d, &inputs[0], &mut b);
            }
            let bits = |v: &[f32]| v.iter().map(|f| f.to_bits()).collect::<Vec<u32>>();
            assert_eq!(bits(&a), bits(&b), "single rows {rows}x{cols}");
            let mut c = vec![0f32; rows];
            unsafe { q8_exact_tb(rows, bpr, rb, &d, &inputs[0], &mut c) };
            assert_eq!(bits(&a), bits(&c), "single blocks {rows}x{cols}");
            for n in 1..=8 {
                let refs: Vec<&[f32]> = inputs[..n].iter().map(|v| v.as_slice()).collect();
                let mut oa = vec![vec![0f32; rows]; n];
                let mut ob = vec![vec![0f32; rows]; n];
                {
                    let mut ma: Vec<&mut [f32]> = oa.iter_mut().map(|v| v.as_mut_slice()).collect();
                    let mut mb: Vec<&mut [f32]> = ob.iter_mut().map(|v| v.as_mut_slice()).collect();
                    unsafe {
                        q8_exact_multi(rows, bpr, rb, &d, &refs, &mut ma);
                        q8_exact_multi_t(rows, bpr, rb, &d, &refs, &mut mb);
                    }
                }
                for j in 0..n {
                    assert_eq!(
                        bits(&oa[j]),
                        bits(&ob[j]),
                        "multi n={n} item {j} {rows}x{cols}"
                    );
                }
            }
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

    /// `fast`, `int8` and `int16` against an f64 reference: max deviation over the RMS of outputs.
    #[test]
    fn other_modes_stay_close_to_reference() {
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
        for (mode, tol) in [
            (CpuKernelMode::Fast, 1e-5),
            (CpuKernelMode::Int8, 3e-2),
            (CpuKernelMode::Int16, 2e-4),
        ] {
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
                CpuKernelMode::Int16,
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
        assert!(q8_with_mode(CpuKernelMode::Int16, 2, 32, &d, &x, &mut o).is_none());
        assert!(q8_with_mode(CpuKernelMode::Classic, 1, 32, &d, &x, &mut o[..1]).is_none());
    }

    #[test]
    fn mode_names_parse() {
        assert_eq!(CpuKernelMode::parse("FAST"), Some(CpuKernelMode::Fast));
        assert_eq!(CpuKernelMode::parse(""), Some(CpuKernelMode::Exact));
        assert_eq!(CpuKernelMode::parse("bogus"), None);
    }
}
