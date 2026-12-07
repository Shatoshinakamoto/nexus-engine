// =============================================================================
// File: crates/nexus-ternary-kernels/examples/ternary_kernel_lab.rs
// Purpose: EXPERIMENTAL lab for latency candidate `LC-29` (docs/research/latency-candidates.md).
//          Measures the grouped 2-bit ternary matvec (`matmul_packed_slice`, the kernel behind
//          every `Ternary2BitGrouped` tensor) against two restructurings of its AVX2 inner loop:
//            current : shipped kernel; per 8 weights it masks x twice and does an add AND a sub
//                      on one accumulator (two dependent vector ops per step)
//            S       : sign-flip form: one masked, sign-flipped x and ONE add per step. Same
//                      additions in the same order, so results are equal (`==`) to `current`;
//                      only the sign of an exact zero can differ
//            M       : S with four accumulators over 32 weights, summed at the end of each group
//                      (reassociated: equal to f32 rounding, not bit-identical)
//          The kernel is compute-bound (2 bits per weight), so the length of the dependency chain
//          decides speed. Examples are not built by `cargo build`; delete this file to remove it.
// Inputs:  none (fixed-seed synthetic weights and activations); optional CLI arg = repetitions.
// Outputs: a text table on stdout and one JSON line.
// Trust boundaries: none crossed (no files, no network).
// Security controls:
//   - CWE-400: repetitions capped at 10,000; matrix shapes are fixed constants.
//   - CWE-119 / CWE-125: unsafe SIMD reads stay inside buffers whose sizes are asserted before
//     the loops (packed = rows * ceil(cols/4), scales = rows * groups, x = cols, out = rows).
// Dependencies: `nexus_ternary_kernels` (this crate). No third-party crates.
// =============================================================================

use nexus_ternary_kernels::matmul_packed_slice;
use std::time::Instant;

/// Deterministic xorshift generator (test data only; not used for anything secret).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn f(&mut self) -> f32 {
        ((self.next() >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
    }
}

/// Packs ternary weights (-1, 0, +1) four per byte: code 0b01 = +1, 0b10 = -1, 0b00 = 0,
/// weight `c` at bits `(c & 3) * 2` of byte `c >> 2` (the layout `matmul_packed_slice` reads).
fn pack(rows: usize, cols: usize, w: &[i8]) -> Vec<u8> {
    let rb = cols.div_ceil(4);
    let mut out = vec![0u8; rows * rb];
    for r in 0..rows {
        for c in 0..cols {
            let code = match w[r * cols + c] {
                1 => 0b01u8,
                -1 => 0b10u8,
                _ => 0,
            };
            out[r * rb + (c >> 2)] |= code << ((c & 3) * 2);
        }
    }
    out
}

#[cfg(target_arch = "x86_64")]
mod cand {
    use std::arch::x86_64::*;

    /// Horizontal sum with the same add order as the shipped `hsum256_ps`.
    #[target_feature(enable = "avx2")]
    unsafe fn hsum(v: __m256) -> f32 {
        let lo = _mm256_castps256_ps128(v);
        let hi = _mm256_extractf128_ps(v, 1);
        let s = _mm_add_ps(lo, hi);
        let sh = _mm_movehdup_ps(s);
        let s2 = _mm_add_ps(s, sh);
        let sh2 = _mm_movehl_ps(s2, s2);
        _mm_cvtss_f32(_mm_add_ss(s2, sh2))
    }

    /// Scalar tail/head step, identical to the shipped kernel's.
    #[inline(always)]
    unsafe fn scalar_step(row_packed: &[u8], x: &[f32], c: usize, acc: &mut f32) {
        let code = (*row_packed.get_unchecked(c >> 2) >> ((c & 3) * 2)) & 0b11;
        if code == 0b01 {
            *acc += *x.get_unchecked(c);
        } else if code == 0b10 {
            *acc -= *x.get_unchecked(c);
        }
    }

    /// Candidate D: the shipped add/sub form and accumulator order, but one 4-byte load and one
    /// broadcast decode 16 weights (two variable shifts) instead of two byte loads + a broadcast per 8.
    /// Same additions in the same order as the shipped kernel, so the result is bit-identical.
    ///
    /// # Safety
    /// AVX2 must be present; buffer sizes are asserted by the caller. The 4-byte read at
    /// `c >> 2` stays inside the row because the loop needs `c + 16 <= ce <= cols` and `c % 4 == 0`.
    #[target_feature(enable = "avx2")]
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn run_d(rows: usize, cols: usize, gs: usize, scales: &[f32], packed: &[u8], x: &[f32], out: &mut [f32]) {
        let gpr = cols.div_ceil(gs);
        let rb = cols.div_ceil(4);
        let sh_lo = _mm256_setr_epi32(0, 2, 4, 6, 8, 10, 12, 14);
        let sh_hi = _mm256_setr_epi32(16, 18, 20, 22, 24, 26, 28, 30);
        let mask3 = _mm256_set1_epi32(0b11);
        let ones = _mm256_set1_epi32(1);
        let twos = _mm256_set1_epi32(2);
        for r in 0..rows {
            let rs = &scales[r * gpr..(r + 1) * gpr];
            let rp = &packed[r * rb..(r + 1) * rb];
            let mut row_acc = 0.0f32;
            for g in 0..gpr {
                let alpha = *rs.get_unchecked(g);
                if alpha == 0.0 {
                    continue;
                }
                let (cs, ce) = (g * gs, (g * gs + gs).min(cols));
                let mut c = cs;
                let mut sacc = 0.0f32;
                while c < ce && (c & 3) != 0 {
                    scalar_step(rp, x, c, &mut sacc);
                    c += 1;
                }
                let mut vacc = _mm256_setzero_ps();
                while c + 16 <= ce {
                    let word = std::ptr::read_unaligned(rp.as_ptr().add(c >> 2) as *const u32);
                    let vw = _mm256_set1_epi32(u32::from_le(word) as i32);
                    for (k, sh) in [(0usize, sh_lo), (8usize, sh_hi)] {
                        let codes = _mm256_and_si256(_mm256_srlv_epi32(vw, sh), mask3);
                        let pos = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, ones));
                        let neg = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, twos));
                        let vx = _mm256_loadu_ps(x.as_ptr().add(c + k));
                        vacc = _mm256_add_ps(vacc, _mm256_and_ps(vx, pos));
                        vacc = _mm256_sub_ps(vacc, _mm256_and_ps(vx, neg));
                    }
                    c += 16;
                }
                while c + 8 <= ce {
                    let b0 = *rp.get_unchecked(c >> 2) as u16;
                    let b1 = *rp.get_unchecked((c >> 2) + 1) as u16;
                    let codes = _mm256_and_si256(_mm256_srlv_epi32(_mm256_set1_epi32((b0 | (b1 << 8)) as i32), sh_lo), mask3);
                    let pos = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, ones));
                    let neg = _mm256_castsi256_ps(_mm256_cmpeq_epi32(codes, twos));
                    let vx = _mm256_loadu_ps(x.as_ptr().add(c));
                    vacc = _mm256_add_ps(vacc, _mm256_and_ps(vx, pos));
                    vacc = _mm256_sub_ps(vacc, _mm256_and_ps(vx, neg));
                    c += 8;
                }
                let mut gacc = sacc + hsum(vacc);
                while c < ce {
                    scalar_step(rp, x, c, &mut gacc);
                    c += 1;
                }
                row_acc += gacc * alpha;
            }
            *out.get_unchecked_mut(r) = row_acc;
        }
    }
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    #[cfg(not(target_arch = "x86_64"))]
    {
        println!("ternary_kernel_lab: x86_64 only");
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        assert!(std::arch::is_x86_feature_detected!("avx2"), "needs AVX2");
        // SECURITY: bounded repetitions (CWE-400).
        let reps: usize = std::env::args().nth(1).and_then(|v| v.parse().ok()).unwrap_or(200).clamp(5, 10_000);
        let gs = 128usize; // converter default (nexus-ollama compiler.rs / direct.rs)
        // Qwen2.5-0.5B FFN shapes (up/gate and down) plus an odd shape that exercises the scalar head/tail paths.
        let shapes = [(4864usize, 896usize), (896, 4864), (1000, 1003)];
        let mut json = Vec::new();
        println!("{:<11} {:>10} {:>10} {:>7} {:>10}", "shape", "current_us", "D_us", "D_x", "bit_equal");
        for (rows, cols) in shapes {
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (rows * 31 + cols) as u64);
            let w: Vec<i8> = (0..rows * cols).map(|_| (rng.next() % 3) as i8 - 1).collect();
            let packed = pack(rows, cols, &w);
            let gpr = cols.div_ceil(gs);
            let scales: Vec<f32> = (0..rows * gpr).map(|_| rng.f().abs() + 0.01).collect();
            let x: Vec<f32> = (0..cols).map(|_| rng.f()).collect();
            // SECURITY: sizes asserted before any unsafe SIMD read (CWE-125).
            assert_eq!(packed.len(), rows * cols.div_ceil(4));
            assert_eq!(scales.len(), rows * gpr);
            let (mut o_cur, mut o_d) = (vec![0f32; rows], vec![0f32; rows]);
            let (mut t_cur, mut t_d) = (Vec::new(), Vec::new());
            // Interleave the three kernels each repetition so machine noise hits all of them alike.
            for _ in 0..reps {
                let t = Instant::now();
                matmul_packed_slice(rows, cols, gs, &scales, &packed, &x, &mut o_cur).expect("kernel");
                t_cur.push(t.elapsed().as_secs_f64() * 1e6);
                let t = Instant::now();
                unsafe { cand::run_d(rows, cols, gs, &scales, &packed, &x, &mut o_d) };
                t_d.push(t.elapsed().as_secs_f64() * 1e6);
            }
            let bit_equal = o_cur.iter().zip(&o_d).all(|(a, b)| a.to_bits() == b.to_bits());
            let (c, d) = (median(&mut t_cur), median(&mut t_d));
            let name = format!("{rows}x{cols}");
            println!("{:<11} {:>10.1} {:>10.1} {:>7.2} {:>10}", name, c, d, c / d, bit_equal);
            json.push(format!("{{\"shape\":\"{name}\",\"current_us\":{c:.1},\"d_us\":{d:.1},\"bit_equal\":{bit_equal}}}"));
        }
        println!("{{\"lab\":\"ternary_kernel\",\"group_size\":{gs},\"reps\":{reps},\"rows\":[{}]}}", json.join(","));
    }
}
