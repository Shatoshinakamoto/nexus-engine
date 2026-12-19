//! attention_fast.rs -- exact AVX2 attention step for one query head (LAT-3, `docs/roadmap/LATENCY-PLAN.md`).
//!
//! Purpose: the one-token attention step (`gqa_attention_step_paged_heads` in `ops.rs`) computes one dot product per
//! cached token through `dot_f32_dispatch` (one dependent add chain, one call per token) and sums the values with a
//! scalar loop. At long context and in batched prefill that kernel was about half of all prefill time on Qwen2.5
//! 0.5B (measured 2026-12-06). This file computes the SAME numbers faster:
//! * scores: four cached tokens at a time, each with its own accumulator, using exactly the operation sequence of
//!   `dot_f32_avx2` per token (8-wide multiply, then add, in index order; the same horizontal sum; the same scalar
//!   tail). Four independent chains instead of one hide the add latency; each token's value is bit-identical.
//! * values: `out[d] += w * v[d]` for every token in order, eight `d` at a time. Every `d` is independent and keeps
//!   its own order of additions, so the result is bit-identical to the scalar loop.
//!   No fused multiply-add is used anywhere, because FMA rounds once and would change results.
//!
//! Inputs / trust boundary: slices already validated by the caller (`ops::gqa_attention_step_paged_heads`): lengths,
//! page counts, head range and options. This file re-checks every slice it indexes with safe slicing before entering
//! the `unsafe` SIMD body (CWE-125, CWE-787); the SIMD body only uses pointers inside those checked slices.
//! Output: one head's `head_dim` floats.
//!
//! Security controls: bounds checked before unsafe loads (CWE-125/787); no allocation beyond the caller's buffers
//! (CWE-400); runtime CPU feature check before any AVX2 instruction (CWE-758 undefined behaviour avoided).
//! `NEXUS_CPU_KERNELS=classic` keeps the old scalar path for A/B runs (the switch the kernel modes already use).
//! LAT-15: on aarch64 the same two loops run with NEON (`scores_neon`, `weighted_values_neon`), each matching the
//! operation order of `dot_f32_neon` / the scalar value loop, so aarch64 results are bit-identical too. NEON is
//! mandatory on aarch64, so no runtime feature check is needed there. Opt-in with `NEXUS_NEON_ATTENTION=1` until it is
//! timed on real ARM hardware. Verified under emulation (qemu-aarch64) in the
//! cloud; speed needs a real ARM machine.
//! Dependencies: `core::arch` only.

#[cfg(target_arch = "x86_64")]
use crate::simd::hsum256_ps;

/// Walks the cached rows of one KV head in token order, page by page, without a division per token (the old loop
/// paid two integer divisions per token and head, which cost more than the 64-wide dot product itself).
///
/// # Security
/// Every row is produced with checked slicing (CWE-125); the walk is bounded by the caller's token count.
#[derive(Clone, Copy)]
struct HeadRows<'a> {
    pages: &'a [&'a [f32]],
    page: usize,
    slot: usize,
    page_tokens: usize,
    kv_stride: usize,
    head_off: usize,
    head_dim: usize,
}

impl<'a> HeadRows<'a> {
    /// Starts at token `first` of KV head `kvh`.
    fn new(
        pages: &'a [&'a [f32]],
        page_tokens: usize,
        kv_stride: usize,
        kvh: usize,
        head_dim: usize,
        first: usize,
    ) -> Self {
        Self {
            pages,
            page: first / page_tokens,
            slot: first % page_tokens,
            page_tokens,
            kv_stride,
            head_off: kvh * head_dim,
            head_dim,
        }
    }

    /// The next token's row (`head_dim` floats, columns `col..col + len` of it).
    #[inline(always)]
    fn next_cols(&mut self, col: usize, len: usize) -> &'a [f32] {
        let off = self.slot * self.kv_stride + self.head_off + col;
        let row = &self.pages[self.page][off..off + len];
        self.slot += 1;
        if self.slot == self.page_tokens {
            self.slot = 0;
            self.page += 1;
        }
        row
    }

    /// The next token's whole row.
    #[inline(always)]
    fn next_row(&mut self) -> &'a [f32] {
        self.next_cols(0, self.head_dim)
    }
}

/// Whether the exact AVX2 attention path may run: AVX2 present and the kernel mode is not `classic`.
pub(crate) fn enabled() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::simd::has_avx2()
            && crate::fast_kernels::cpu_kernel_mode() != crate::fast_kernels::CpuKernelMode::Classic
    }
    #[cfg(target_arch = "aarch64")]
    {
        // NEON is part of the aarch64 baseline (no feature check needed); `classic` still selects the scalar path.
        // Opt-in until timed on real ARM hardware (owner rule: only measured winners ship on by default):
        // `NEXUS_NEON_ATTENTION=1`. Results are bit-identical either way.
        // `cpu_kernel_mode()` reports `classic` on every non-x86 CPU (its kernels are x86-only), so read the switch
        // itself here: only an explicit `NEXUS_CPU_KERNELS=classic` keeps the scalar path.
        neon_opt_in() && std::env::var("NEXUS_CPU_KERNELS").map_or(true, |v| v.trim() != "classic")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// `NEXUS_NEON_ATTENTION=1` (read once): turns on the NEON attention bodies on aarch64 (LAT-15).
///
/// # Security
/// Only the exact value `1` enables it; anything else keeps the scalar path (fail closed to the known path).
#[cfg(target_arch = "aarch64")]
fn neon_opt_in() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("NEXUS_NEON_ATTENTION").as_deref() == Ok("1"))
}

/// Scores `q` against the keys of tokens `first..first + scores.len()` for KV head `kvh`, writing
/// `dot(q, k_t) * scale` (then the optional soft-cap) into `scores`, bit-identical to the scalar kernel.
///
/// # Arguments
/// * `q` - one query head, `head_dim` floats.
/// * `k_pages` - KV pages; token `t` of KV head `kvh` starts at `(t % page_tokens) * kv_stride + kvh * head_dim` in
///   page `t / page_tokens`.
/// * `softcap` - Gemma 2 soft-cap, applied exactly as in `ops.rs`.
///
/// # Security
/// Every key row is taken with checked slicing before the SIMD body reads it (CWE-125).
#[allow(clippy::too_many_arguments)]
pub(crate) fn scores(
    q: &[f32],
    k_pages: &[&[f32]],
    page_tokens: usize,
    kv_stride: usize,
    kvh: usize,
    first: usize,
    scale: f32,
    softcap: Option<f32>,
    scores: &mut [f32],
) {
    let rows = HeadRows::new(k_pages, page_tokens, kv_stride, kvh, q.len(), first);
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `enabled()` checked AVX2 before this kernel was chosen; every row is a checked slice of `q.len()`.
    unsafe {
        scores_avx2(q, rows, scale, softcap, scores)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64; every row is a checked slice of `q.len()` floats.
    unsafe {
        scores_neon(q, rows, scale, softcap, scores)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    scores_portable(q, rows, scale, softcap, scores)
}

/// Portable body of [`scores`] (other targets; `enabled()` is false there, so this is only a safety net).
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn scores_portable(
    q: &[f32],
    mut rows: HeadRows<'_>,
    scale: f32,
    softcap: Option<f32>,
    scores: &mut [f32],
) {
    for s in scores.iter_mut() {
        let raw = crate::simd::dot_f32_dispatch(q, rows.next_row()) * scale;
        *s = match softcap {
            Some(cap) => cap * (raw / cap).tanh(),
            None => raw,
        };
    }
}

/// AVX2 body of [`scores`]: four tokens per step, each with `dot_f32_avx2`'s exact operation order.
///
/// # Safety
/// The CPU must support AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scores_avx2(
    q: &[f32],
    mut rows: HeadRows<'_>,
    scale: f32,
    softcap: Option<f32>,
    scores: &mut [f32],
) {
    let finish = |raw: f32| match softcap {
        Some(cap) => cap * (raw / cap).tanh(),
        None => raw,
    };
    let n = scores.len();
    let mut i = 0;
    while i + 4 <= n {
        let ks = [
            rows.next_row(),
            rows.next_row(),
            rows.next_row(),
            rows.next_row(),
        ];
        let d = dot4_avx2(q, ks);
        for j in 0..4 {
            scores[i + j] = finish(d[j] * scale);
        }
        i += 4;
    }
    while i < n {
        let d = dot4_avx2(q, [rows.next_row(); 4]);
        scores[i] = finish(d[0] * scale);
        i += 1;
    }
}

/// Four dot products of `q` with four keys, each with exactly `dot_f32_avx2`'s operation order (8-wide multiply then
/// add, the same horizontal sum, the same scalar tail).
///
/// # Safety
/// The CPU must support AVX2 and every slice in `ks` must have `q.len()` elements.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn dot4_avx2(q: &[f32], ks: [&[f32]; 4]) -> [f32; 4] {
    use std::arch::x86_64::*;
    let n = q.len();
    let mut acc = [_mm256_setzero_ps(); 4];
    let mut i = 0usize;
    while i + 8 <= n {
        let vq = _mm256_loadu_ps(q.as_ptr().add(i));
        for j in 0..4 {
            let vk = _mm256_loadu_ps(ks[j].as_ptr().add(i));
            // Same as dot_f32_avx2: separate multiply then add (no FMA), so rounding is identical.
            acc[j] = _mm256_add_ps(acc[j], _mm256_mul_ps(vq, vk));
        }
        i += 8;
    }
    let mut out = [0.0f32; 4];
    for j in 0..4 {
        let mut sum = hsum256_ps(acc[j]);
        let mut r = i;
        while r < n {
            sum += *q.get_unchecked(r) * *ks[j].get_unchecked(r);
            r += 1;
        }
        out[j] = sum;
    }
    out
}

/// `out = sum_t weights[t] * v_t` over tokens `first..first + weights.len()` of KV head `kvh`, in token order, with
/// `out` zeroed first: bit-identical to the scalar loop in `ops.rs`.
///
/// # Security
/// Value rows are taken with checked slicing before the SIMD body reads them (CWE-125).
pub(crate) fn weighted_values(
    weights: &[f32],
    v_pages: &[&[f32]],
    page_tokens: usize,
    kv_stride: usize,
    kvh: usize,
    first: usize,
    out: &mut [f32],
) {
    let rows = HeadRows::new(v_pages, page_tokens, kv_stride, kvh, out.len(), first);
    out.fill(0.0);
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `enabled()` checked AVX2 before this kernel was chosen; rows are checked slices of `out.len()` floats.
    unsafe {
        weighted_values_avx2(weights, rows, out)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64; rows are checked slices of `out.len()` floats.
    unsafe {
        weighted_values_neon(weights, rows, out)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let mut rows = rows;
        for &w in weights {
            let v = rows.next_row();
            for d in 0..out.len() {
                out[d] += w * v[d];
            }
        }
    }
}

/// Like [`weighted_values`] but adds to `out` instead of zeroing it first (shared-prefix tiles: the value pass of
/// one query is split into several token ranges, called in token order, so each column keeps its order of
/// additions and the result is bit-identical to one call over the whole range).
///
/// # Security
/// Same checked slicing as [`weighted_values`] (CWE-125).
pub(crate) fn weighted_values_accumulate(
    weights: &[f32],
    v_pages: &[&[f32]],
    page_tokens: usize,
    kv_stride: usize,
    kvh: usize,
    first: usize,
    out: &mut [f32],
) {
    let rows = HeadRows::new(v_pages, page_tokens, kv_stride, kvh, out.len(), first);
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `enabled()` checked AVX2 before this kernel was chosen; rows are checked slices of `out.len()` floats.
    unsafe {
        weighted_values_avx2(weights, rows, out)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is mandatory on aarch64; rows are checked slices of `out.len()` floats.
    unsafe {
        weighted_values_neon(weights, rows, out)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let mut rows = rows;
        for &w in weights {
            let v = rows.next_row();
            for d in 0..out.len() {
                out[d] += w * v[d];
            }
        }
    }
}

/// AVX2 body of [`weighted_values`]: columns in blocks of up to 32 floats kept in registers across all tokens, then a
/// scalar pass for the last `head_dim % 8` columns. Each column keeps its token order (multiply then add, no FMA).
///
/// # Safety
/// The CPU must support AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn weighted_values_avx2(weights: &[f32], rows: HeadRows<'_>, out: &mut [f32]) {
    use std::arch::x86_64::*;
    let head_dim = out.len();
    let full = head_dim / 8 * 8;
    let mut d0 = 0;
    while d0 < full {
        let regs = ((full - d0) / 8).min(4);
        let mut acc = [_mm256_setzero_ps(); 4];
        for (r, a) in acc.iter_mut().enumerate().take(regs) {
            *a = _mm256_loadu_ps(out.as_ptr().add(d0 + 8 * r));
        }
        let mut walk = HeadRows { ..rows };
        for &w in weights {
            let v = walk.next_cols(d0, regs * 8);
            let vw = _mm256_set1_ps(w);
            for (r, a) in acc.iter_mut().enumerate().take(regs) {
                *a = _mm256_add_ps(
                    *a,
                    _mm256_mul_ps(vw, _mm256_loadu_ps(v.as_ptr().add(8 * r))),
                );
            }
        }
        for (r, a) in acc.iter().enumerate().take(regs) {
            _mm256_storeu_ps(out.as_mut_ptr().add(d0 + 8 * r), *a);
        }
        d0 += regs * 8;
    }
    if full < head_dim {
        let mut walk = HeadRows { ..rows };
        for &w in weights {
            let v = walk.next_row();
            for d in full..head_dim {
                out[d] += w * v[d];
            }
        }
    }
}

/// NEON body of [`scores`] (LAT-15): four tokens per step, each with exactly `dot_f32_neon`'s operation order
/// (4-wide `vmlaq_f32`, which is a separate multiply and add on AArch64, then `vaddvq_f32`, then the scalar tail).
///
/// # Safety
/// aarch64 only (NEON is baseline); every row has `q.len()` elements (checked slicing in `HeadRows`).
#[cfg(target_arch = "aarch64")]
unsafe fn scores_neon(
    q: &[f32],
    mut rows: HeadRows<'_>,
    scale: f32,
    softcap: Option<f32>,
    scores: &mut [f32],
) {
    let finish = |raw: f32| match softcap {
        Some(cap) => cap * (raw / cap).tanh(),
        None => raw,
    };
    let n = scores.len();
    let mut i = 0;
    while i + 4 <= n {
        let ks = [
            rows.next_row(),
            rows.next_row(),
            rows.next_row(),
            rows.next_row(),
        ];
        let d = dot4_neon(q, ks);
        for j in 0..4 {
            scores[i + j] = finish(d[j] * scale);
        }
        i += 4;
    }
    while i < n {
        let d = dot4_neon(q, [rows.next_row(); 4]);
        scores[i] = finish(d[0] * scale);
        i += 1;
    }
}

/// Four dot products, each in `dot_f32_neon`'s exact order.
///
/// # Safety
/// aarch64 only; every slice in `ks` must have `q.len()` elements.
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn dot4_neon(q: &[f32], ks: [&[f32]; 4]) -> [f32; 4] {
    use std::arch::aarch64::*;
    let n = q.len();
    let mut acc = [vdupq_n_f32(0.0); 4];
    let mut i = 0usize;
    while i + 4 <= n {
        let vq = vld1q_f32(q.as_ptr().add(i));
        for j in 0..4 {
            // Same intrinsic as dot_f32_neon, so rounding is identical.
            acc[j] = vmlaq_f32(acc[j], vq, vld1q_f32(ks[j].as_ptr().add(i)));
        }
        i += 4;
    }
    let mut out = [0.0f32; 4];
    for j in 0..4 {
        let mut sum = vaddvq_f32(acc[j]);
        let mut r = i;
        while r < n {
            sum += *q.get_unchecked(r) * *ks[j].get_unchecked(r);
            r += 1;
        }
        out[j] = sum;
    }
    out
}

/// NEON body of [`weighted_values`] (LAT-15): columns in blocks of up to 32 floats (8 registers) kept across all
/// tokens, then a scalar pass for the last `head_dim % 4` columns. Each column keeps its token order with a separate
/// multiply then add (`vmulq_f32` + `vaddq_f32`, no fused multiply-add), so it equals the scalar loop bit for bit.
///
/// # Safety
/// aarch64 only; rows are checked slices of `out.len()` floats.
#[cfg(target_arch = "aarch64")]
unsafe fn weighted_values_neon(weights: &[f32], rows: HeadRows<'_>, out: &mut [f32]) {
    use std::arch::aarch64::*;
    let head_dim = out.len();
    let full = head_dim / 4 * 4;
    let mut d0 = 0;
    while d0 < full {
        let regs = ((full - d0) / 4).min(8);
        let mut acc = [vdupq_n_f32(0.0); 8];
        for (r, a) in acc.iter_mut().enumerate().take(regs) {
            *a = vld1q_f32(out.as_ptr().add(d0 + 4 * r));
        }
        let mut walk = HeadRows { ..rows };
        for &w in weights {
            let v = walk.next_cols(d0, regs * 4);
            let vw = vdupq_n_f32(w);
            for (r, a) in acc.iter_mut().enumerate().take(regs) {
                *a = vaddq_f32(*a, vmulq_f32(vw, vld1q_f32(v.as_ptr().add(4 * r))));
            }
        }
        for (r, a) in acc.iter().enumerate().take(regs) {
            vst1q_f32(out.as_mut_ptr().add(d0 + 4 * r), *a);
        }
        d0 += regs * 4;
    }
    if full < head_dim {
        let mut walk = HeadRows { ..rows };
        for &w in weights {
            let v = walk.next_row();
            for d in full..head_dim {
                out[d] += w * v[d];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::ops::{gqa_attention_step_paged_heads, AttentionOptions};

    /// Deterministic pseudo-random floats in about [-2, 2] (no external crate).
    fn fill(n: usize, seed: u64) -> Vec<f32> {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                ((s >> 40) as f32 / (1u64 << 24) as f32) * 4.0 - 2.0
            })
            .collect()
    }

    /// The fast path must equal the scalar reference bit for bit, for odd head sizes, windows and soft-caps.
    #[test]
    fn fast_attention_is_bit_identical_to_scalar() {
        for &(n_q, n_kv, hd, seq, page) in &[
            (14usize, 2usize, 64usize, 37usize, 16usize),
            (8, 8, 72, 50, 16),
            (4, 1, 13, 9, 4),
            (6, 3, 128, 70, 32),
        ] {
            let kv_stride = n_kv * hd;
            let pages = seq.div_ceil(page);
            let kp: Vec<Vec<f32>> = (0..pages)
                .map(|p| fill(page * kv_stride, 10 + p as u64))
                .collect();
            let vp: Vec<Vec<f32>> = (0..pages)
                .map(|p| fill(page * kv_stride, 99 + p as u64))
                .collect();
            let kr: Vec<&[f32]> = kp.iter().map(|v| v.as_slice()).collect();
            let vr: Vec<&[f32]> = vp.iter().map(|v| v.as_slice()).collect();
            let q = fill(n_q * hd, 7);
            for opts in [
                AttentionOptions::default(),
                AttentionOptions {
                    window: Some(5),
                    softcap: Some(30.0),
                    ..Default::default()
                },
            ] {
                let mut fast = vec![0.0f32; n_q * hd];
                gqa_attention_step_paged_heads(
                    &q,
                    &kr,
                    &vr,
                    page,
                    seq,
                    n_q,
                    n_kv,
                    hd,
                    opts,
                    0..n_q,
                    &mut fast,
                )
                .unwrap();
                let mut slow = vec![0.0f32; n_q * hd];
                super::super::ops::attention_heads_scalar_for_tests(
                    &q, &kr, &vr, page, seq, n_q, n_kv, hd, opts, &mut slow,
                );
                assert_eq!(
                    fast.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                    slow.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                    "n_q={n_q} hd={hd} seq={seq}"
                );
                // Splitting the heads gives the same bits as one call.
                let mut split = vec![0.0f32; n_q * hd];
                let mid = n_q / 2;
                let (a, b) = split.split_at_mut(mid * hd);
                gqa_attention_step_paged_heads(
                    &q,
                    &kr,
                    &vr,
                    page,
                    seq,
                    n_q,
                    n_kv,
                    hd,
                    opts,
                    0..mid,
                    a,
                )
                .unwrap();
                gqa_attention_step_paged_heads(
                    &q,
                    &kr,
                    &vr,
                    page,
                    seq,
                    n_q,
                    n_kv,
                    hd,
                    opts,
                    mid..n_q,
                    b,
                )
                .unwrap();
                assert_eq!(split, fast);
            }
        }
    }
}
