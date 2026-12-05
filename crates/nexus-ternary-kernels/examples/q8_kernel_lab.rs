// =============================================================================
// File: crates/nexus-ternary-kernels/examples/q8_kernel_lab.rs
// Purpose: EXPERIMENTAL lab for roadmap row `RTM-5` (docs/roadmap/RUNTIME-METHODS-PLAN.md).
//          Measures how close the engine's Q8_0 matvec gets to the machine's memory
//          bandwidth ceiling, and how much two kernel restructurings recover:
//            current : the shipped `matvec_q8_0_dispatch` (per-block horizontal sum)
//            A       : same arithmetic, block sums kept in a vector register and scaled
//                      with one FMA; one horizontal sum per ROW (exact to f32 rounding,
//                      reassociated, so not bit-identical)
//            B       : activations quantised once per matvec to Q8 (per-32 scale, the
//                      llama.cpp `vec_dot_q8_0_q8_0` scheme) and multiplied with integer
//                      maddubs/madd; lossy in the activation, like llama.cpp
//          Decode streams every weight once per token, so the right yardstick is GB/s of
//          weights consumed versus the probe bandwidth (`nexus-fit`).
//          Examples are not built by `cargo build`; delete this file to remove the lab.
// Inputs:  none (synthetic matrices from a fixed-seed generator); CLI arg = MiB of weights.
// Outputs: a text table on stdout.
// Trust boundaries: none crossed (no files, no network).
// Security controls:
//   - CWE-400: weight set capped at 2048 MiB; threads capped at 64.
//   - CWE-119 / CWE-125: unsafe SIMD reads stay inside buffers whose sizes are checked
//     before the loops (rows * row_bytes == data.len(), cols % 32 == 0).
// Dependencies: `nexus_ternary_kernels` (this crate). No third-party crates.
// =============================================================================

use nexus_ternary_kernels::simd::matvec_q8_0_dispatch;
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
}

/// f32 -> IEEE half bits for normal values in range (test-data helper).
fn f32_to_f16_bits(v: f32) -> u16 {
    let b = v.to_bits();
    let sign = ((b >> 16) & 0x8000) as u16;
    let exp = ((b >> 23) & 0xff) as i32 - 127 + 15;
    let man = ((b >> 13) & 0x3ff) as u16;
    if exp <= 0 {
        return sign;
    }
    sign | ((exp as u16) << 10) | man
}

fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h & 0x8000) as u32) << 16;
    let exp = ((h >> 10) & 0x1f) as u32;
    let man = (h & 0x3ff) as u32;
    if exp == 0 {
        return f32::from_bits(sign);
    }
    f32::from_bits(sign | ((exp + 127 - 15) << 23) | (man << 13))
}

/// Builds a random Q8_0 matrix: per 32 weights, an f16 scale then 32 signed bytes.
fn make_q8(rows: usize, cols: usize, rng: &mut Rng) -> Vec<u8> {
    let bpr = cols / 32;
    let mut d = Vec::with_capacity(rows * bpr * 34);
    for _ in 0..rows * bpr {
        let s = 0.002 + (rng.next() % 1000) as f32 * 1e-5;
        d.extend_from_slice(&f32_to_f16_bits(s).to_le_bytes());
        for _ in 0..32 {
            d.push((rng.next() % 255) as u8);
        }
    }
    d
}

/// Variant A: vector accumulation across blocks, one horizontal sum per row.
///
/// # Safety
/// Caller guarantees AVX2+FMA, `data.len() == rows * (cols/32) * 34`, `x.len() == cols`,
/// `out.len() == rows`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn matvec_a(rows: usize, cols: usize, data: &[u8], x: &[f32], out: &mut [f32]) {
    use std::arch::x86_64::*;
    let bpr = cols / 32;
    let row_bytes = bpr * 34;
    for r in 0..rows {
        let row = data.as_ptr().add(r * row_bytes);
        let mut acc = _mm256_setzero_ps();
        for b in 0..bpr {
            let blk = row.add(b * 34);
            let d = f16_to_f32(u16::from_le_bytes([*blk, *blk.add(1)]));
            let q = blk.add(2);
            let xp = x.as_ptr().add(b * 32);
            let mut v = _mm256_setzero_ps();
            for c in 0..4 {
                let q8 = _mm_loadl_epi64(q.add(c * 8) as *const __m128i);
                let qf = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q8));
                v = _mm256_fmadd_ps(qf, _mm256_loadu_ps(xp.add(c * 8)), v);
            }
            acc = _mm256_fmadd_ps(v, _mm256_set1_ps(d), acc);
        }
        let hi = _mm256_extractf128_ps(acc, 1);
        let s = _mm_add_ps(_mm256_castps256_ps128(acc), hi);
        let s = _mm_add_ps(s, _mm_movehl_ps(s, s));
        let s = _mm_add_ss(s, _mm_shuffle_ps(s, s, 1));
        *out.get_unchecked_mut(r) = _mm_cvtss_f32(s);
    }
}

/// Quantises activations to Q8 blocks: per 32 values one f32 scale and 32 i8.
fn quantize_x(x: &[f32]) -> (Vec<f32>, Vec<i8>) {
    let mut sc = Vec::with_capacity(x.len() / 32);
    let mut q = Vec::with_capacity(x.len());
    for blk in x.chunks(32) {
        let amax = blk.iter().fold(0.0f32, |m, v| m.max(v.abs()));
        let d = amax / 127.0;
        let inv = if d > 0.0 { 1.0 / d } else { 0.0 };
        sc.push(d);
        for v in blk {
            q.push((v * inv).round().clamp(-127.0, 127.0) as i8);
        }
    }
    (sc, q)
}

/// Variant B: integer dot products against Q8 activations.
///
/// # Safety
/// As [`matvec_a`]; additionally `xs.len() == cols/32`, `xq.len() == cols`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn matvec_b(rows: usize, cols: usize, data: &[u8], xs: &[f32], xq: &[i8], out: &mut [f32]) {
    use std::arch::x86_64::*;
    let bpr = cols / 32;
    let row_bytes = bpr * 34;
    let ones = _mm256_set1_epi16(1);
    for r in 0..rows {
        let row = data.as_ptr().add(r * row_bytes);
        let mut acc = _mm256_setzero_ps();
        for b in 0..bpr {
            let blk = row.add(b * 34);
            let d = f16_to_f32(u16::from_le_bytes([*blk, *blk.add(1)])) * *xs.get_unchecked(b);
            let w = _mm256_loadu_si256(blk.add(2) as *const __m256i);
            let a = _mm256_loadu_si256(xq.as_ptr().add(b * 32) as *const __m256i);
            // maddubs needs unsigned x signed: |w| * sign(a, w).
            let aw = _mm256_sign_epi8(w, w);
            let sa = _mm256_sign_epi8(a, w);
            let p16 = _mm256_maddubs_epi16(aw, sa);
            let p32 = _mm256_madd_epi16(p16, ones);
            acc = _mm256_fmadd_ps(_mm256_cvtepi32_ps(p32), _mm256_set1_ps(d), acc);
        }
        let hi = _mm256_extractf128_ps(acc, 1);
        let s = _mm_add_ps(_mm256_castps256_ps128(acc), hi);
        let s = _mm_add_ps(s, _mm_movehl_ps(s, s));
        let s = _mm_add_ss(s, _mm_shuffle_ps(s, s, 1));
        *out.get_unchecked_mut(r) = _mm_cvtss_f32(s);
    }
}

/// f64 reference for one row block.
fn reference(rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Vec<f64> {
    let bpr = cols / 32;
    (0..rows)
        .map(|r| {
            let mut acc = 0.0f64;
            for b in 0..bpr {
                let blk = &data[(r * bpr + b) * 34..(r * bpr + b + 1) * 34];
                let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]])) as f64;
                for j in 0..32 {
                    acc += d * (blk[2 + j] as i8 as f64) * x[b * 32 + j] as f64;
                }
            }
            acc
        })
        .collect()
}

/// Runs `f` over every matrix with rows split across `threads` scoped threads (the
/// engine's row-sharding scheme) and returns weight GB/s.
fn run<F>(mats: &[Vec<u8>], rows: usize, cols: usize, threads: usize, reps: usize, f: F) -> f64
where
    F: Fn(usize, &[u8], &mut [f32]) + Sync,
{
    let row_bytes = cols / 32 * 34;
    let per = rows.div_ceil(threads);
    let mut best = f64::MAX;
    let mut out = vec![0f32; rows];
    for _ in 0..reps {
        let t0 = Instant::now();
        for m in mats {
            std::thread::scope(|s| {
                for (i, o) in out.chunks_mut(per).enumerate() {
                    let f = &f;
                    let lo = i * per;
                    let part = &m[lo * row_bytes..(lo + o.len()) * row_bytes];
                    s.spawn(move || f(o.len(), part, o));
                }
            });
        }
        best = best.min(t0.elapsed().as_secs_f64());
    }
    std::hint::black_box(&out);
    mats.iter().map(|m| m.len()).sum::<usize>() as f64 / best / 1e9
}

fn main() {
    // SECURITY: cap the synthetic weight set (CWE-400).
    let mib: usize = std::env::args()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(512)
        .clamp(64, 2048);
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(8)
        .min(64);
    let (rows, cols) = (8192usize, 3072usize); // Phi-4-mini FFN-up shape
    let per_mat = rows * cols / 32 * 34;
    let n = (mib << 20).div_ceil(per_mat).max(1);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mats: Vec<Vec<u8>> = (0..n).map(|_| make_q8(rows, cols, &mut rng)).collect();
    let x: Vec<f32> = (0..cols)
        .map(|_| ((rng.next() % 2001) as f32 - 1000.0) / 1000.0)
        .collect();
    assert!(cols % 32 == 0 && mats.iter().all(|m| m.len() == per_mat));
    println!(
        "weights {:.0} MiB in {} matrices {}x{}, {} threads",
        (n * per_mat) as f64 / 1048576.0,
        n,
        rows,
        cols,
        threads
    );

    // Accuracy against an f64 reference on the first 256 rows.
    let refv = reference(256, cols, &mats[0], &x);
    // Error = largest absolute deviation divided by the RMS of the reference outputs
    // (a per-element relative error explodes on outputs that happen to be near zero).
    let rms = (refv.iter().map(|v| v * v).sum::<f64>() / refv.len() as f64)
        .sqrt()
        .max(1e-12);
    let err = |o: &[f32]| {
        o.iter()
            .zip(&refv)
            .map(|(a, b)| (*a as f64 - b).abs())
            .fold(0.0, f64::max)
            / rms
    };
    let mut o = vec![0f32; 256];
    let part = &mats[0][..256 * cols / 32 * 34];
    matvec_q8_0_dispatch(256, cols, part, &x, &mut o).expect("sizes checked");
    let e_cur = err(&o);
    let g_cur = run(&mats, rows, cols, threads, 5, |r, d, o| {
        matvec_q8_0_dispatch(r, cols, d, &x, o).expect("sizes checked");
    });
    println!("current  {g_cur:>6.2} GB/s  max err/rms {e_cur:.2e}");

    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma") {
        // SAFETY: features detected; buffer sizes asserted above and per-thread slices are
        // exact multiples of row_bytes.
        unsafe { matvec_a(256, cols, part, &x, &mut o) };
        let e_a = err(&o);
        let g_a = run(&mats, rows, cols, threads, 5, |r, d, o| unsafe {
            matvec_a(r, cols, d, &x, o)
        });
        println!(
            "A        {g_a:>6.2} GB/s  max err/rms {e_a:.2e}  ({:.2}x)",
            g_a / g_cur
        );
        let (xs, xq) = quantize_x(&x);
        unsafe { matvec_b(256, cols, part, &xs, &xq, &mut o) };
        let e_b = err(&o);
        let g_b = run(&mats, rows, cols, threads, 5, |r, d, o| unsafe {
            matvec_b(r, cols, d, &xs, &xq, o)
        });
        println!(
            "B        {g_b:>6.2} GB/s  max err/rms {e_b:.2e}  ({:.2}x)",
            g_b / g_cur
        );
    }
}
