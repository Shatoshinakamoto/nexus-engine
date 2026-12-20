// =============================================================================
// File: crates/nexus-ternary-kernels/tests/quant_drift_bounds.rs
// Purpose: Property-based quantization drift bounds (roadmap D12, audit item #22,
//          previously MISSING). Over many seeded-random matrices and vectors, this
//          asserts the PROVABLE error bounds of the ternary (BitNet-style absmean)
//          quantizer and that the CPU and SIMD matmul backends never diverge.
//
//          "Property-based" here = a deterministic xorshift PRNG generates a large,
//          varied population of inputs (shapes, scales, sign mixes, sparsity, a few
//          adversarial degenerate cases) and every generated case must satisfy the
//          invariants. No external proptest crate is pulled in (dependency hygiene;
//          the repo adds no crate for what a 20-line seeded generator does safely).
//
// Trust boundary: test-only. This file exercises the public quantizer API; it adds
// no runtime code and ships nowhere.
//
// What it guards (why these bounds hold):
//   Let alpha = mean_ij |W_ij| and W~_ij = alpha * clip(round(W_ij/alpha), -1, 1).
//   1. Range safety (CWE-20 / CWE-125): every decoded code is in {-1, 0, +1}.
//   2. Scale correctness: the stored alpha equals the absmean of the input.
//   3. Per-element drift bound: |W_ij - W~_ij| <= max(0.5*alpha, |W_ij| - alpha).
//      (Within [-1.5a,1.5a] rounding error <= 0.5a; beyond, clipping error = |W|-a.)
//   4. Matvec drift bound: |(W x)_r - (W~ x)_r| <= sum_c bound_c * |x_c|.
//   5. Backend equivalence: matmul_cpu, matmul_simd and matmul(Backend::Cpu/Simd)
//      agree (same integer zero-skipping arithmetic) and all equal the explicit
//      reconstruction W~ x. A SIMD tail-handling bug would break this.
//
// Standards: NIST SSDF PW.7 / RV (property/metamorphic testing of a numerical
//   kernel), OWASP ASVS V5 (output correctness), CWE-682 (incorrect calculation)
//   as the class these bounds guard against.
// =============================================================================

// These tests index parallel arrays (w / recon / x and y_cpu / y_simd / ...) by a computed
// flat index `idx = r*cols + c`. Explicit range loops with that arithmetic are clearer and less
// error-prone here than nested `zip`/`enumerate` chains, so the range-loop lint is allowed.
#![allow(clippy::needless_range_loop)]

use nexus_ternary_kernels::{Backend, QuantizedTernaryMatrix, TernaryValue};

/// Deterministic xorshift64* PRNG — reproducible "property" inputs with no dep.
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        // Avoid the zero state (xorshift's fixed point).
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform f32 in [-scale, scale].
    fn signed(&mut self, scale: f32) -> f32 {
        // 24-bit mantissa worth of entropy -> uniform in [0,1).
        let u = (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32;
        (u * 2.0 - 1.0) * scale
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % (n as u64)) as usize
    }
}

/// Reconstruct W~ exactly as the matmul path does: decoded code times `alpha as f32`.
fn reconstruct(q: &QuantizedTernaryMatrix) -> Vec<f32> {
    let alpha = q.alpha as f32;
    (0..q.rows * q.cols)
        .map(|idx| match q.get_value(idx) {
            TernaryValue::PosOne => alpha,
            TernaryValue::NegOne => -alpha,
            TernaryValue::Zero => 0.0,
        })
        .collect()
}

/// The provable per-element reconstruction bound (in f64), plus a small slack for
/// the f32 cast of alpha that the quantizer uses internally.
fn elem_bound(w: f32, alpha: f64) -> f64 {
    let half = 0.5 * alpha;
    let clip = (w.abs() as f64) - alpha;
    let base = if clip > half { clip } else { half };
    // Slack: alpha's f32 round-trip (<= alpha * 2^-23) plus a tiny absolute epsilon.
    base + alpha * (2.0_f64).powi(-22) + 1e-6
}

#[test]
fn ternary_quant_drift_and_backend_equivalence_hold_over_random_population() {
    let mut rng = Rng::new(0xD12_0BEE5);
    let mut cases = 0usize;

    for trial in 0..300usize {
        // Varied shapes, including a column count that is not a multiple of any SIMD
        // lane width so the SIMD tail path is exercised.
        let rows = 1 + rng.below(9);
        let cols = 1 + rng.below(37);
        let n = rows * cols;

        // Varied magnitude so some weights land in the clip region (|W| > alpha) and
        // some in the round region, across trials.
        let scale = match trial % 4 {
            0 => 0.01,
            1 => 1.0,
            2 => 50.0,
            _ => rng.signed(10.0).abs() + 0.001,
        };

        let mut w = vec![0.0f32; n];
        for v in w.iter_mut() {
            *v = rng.signed(scale);
        }
        // Inject some exact zeros and some large outliers (clip region) sometimes.
        if trial % 3 == 0 {
            for _ in 0..(n / 4).max(1) {
                w[rng.below(n)] = 0.0;
            }
        }
        if trial % 5 == 0 {
            w[rng.below(n)] = scale * 100.0; // forces clipping
        }

        let q = QuantizedTernaryMatrix::quantize(rows, cols, &w).expect("quantize");

        // (1) Range safety: every decoded value is a valid ternary value.
        for idx in 0..n {
            let v = q.get_value(idx);
            assert!(
                matches!(
                    v,
                    TernaryValue::PosOne | TernaryValue::NegOne | TernaryValue::Zero
                ),
                "trial {trial}: decoded value out of ternary range at {idx}"
            );
        }

        // (2) Scale correctness: alpha == absmean of the input.
        let expect_alpha = w.iter().map(|&x| (x as f64).abs()).sum::<f64>() / (n as f64);
        assert!(
            (q.alpha - expect_alpha).abs() <= expect_alpha * 1e-12 + 1e-12,
            "trial {trial}: alpha {} != absmean {}",
            q.alpha,
            expect_alpha
        );

        let recon = reconstruct(&q);

        // (3) Per-element drift bound.
        if q.alpha > 0.0 {
            for i in 0..n {
                let err = (w[i] as f64 - recon[i] as f64).abs();
                let bound = elem_bound(w[i], q.alpha);
                assert!(
                    err <= bound,
                    "trial {trial}: elem {i} drift {err} exceeds bound {bound} (w={}, alpha={})",
                    w[i],
                    q.alpha
                );
            }
        } else {
            // All-zero matrix: reconstruction is exactly zero (CWE-369 safe path).
            assert!(
                recon.iter().all(|&v| v == 0.0),
                "trial {trial}: zero-alpha not all zero"
            );
        }

        // Build a random input vector.
        let mut x = vec![0.0f32; cols];
        for v in x.iter_mut() {
            *v = rng.signed(3.0);
        }

        let y_cpu = q.matmul_cpu(&x);
        let y_simd = q.matmul_simd(&x);
        let y_api_cpu = q.matmul(&x, Backend::Cpu).expect("matmul cpu");
        let y_api_simd = q.matmul(&x, Backend::Simd).expect("matmul simd");

        // (5) Backend equivalence: the two kernels and the dispatch API must agree.
        // The arithmetic is integer zero-skipping scaled by alpha, so differences are
        // only float summation order; keep the tolerance tight.
        let fp_tol = |a: f32, b: f32| {
            let scale = a.abs().max(b.abs()).max(1.0);
            (a - b).abs() <= 1e-4 * scale
        };
        for r in 0..rows {
            assert!(
                fp_tol(y_cpu[r], y_simd[r]),
                "trial {trial}: cpu/simd diverge at row {r}: {} vs {}",
                y_cpu[r],
                y_simd[r]
            );
            assert!(
                fp_tol(y_cpu[r], y_api_cpu[r]),
                "trial {trial}: cpu/api diverge at row {r}"
            );
            assert!(
                fp_tol(y_simd[r], y_api_simd[r]),
                "trial {trial}: simd/api diverge at row {r}"
            );
        }

        // (4) Matvec drift bound: the quantized matvec stays within the sum of the
        // per-element bounds weighted by |x|, versus the true (unquantized) matvec.
        for r in 0..rows {
            let mut y_true = 0.0f64;
            let mut y_quant = 0.0f64;
            let mut bound = 0.0f64;
            for c in 0..cols {
                let idx = r * cols + c;
                y_true += w[idx] as f64 * x[c] as f64;
                y_quant += recon[idx] as f64 * x[c] as f64;
                let b = if q.alpha > 0.0 {
                    elem_bound(w[idx], q.alpha)
                } else {
                    0.0
                };
                bound += b * (x[c].abs() as f64);
            }
            // y_quant computed here must match the kernel output (consistency of the
            // reconstruction with the executed matmul).
            assert!(
                (y_quant - y_cpu[r] as f64).abs() <= 1e-3 * (1.0 + y_quant.abs()),
                "trial {trial}: row {r} explicit recon {y_quant} != kernel {}",
                y_cpu[r]
            );
            // The drift between true and quantized output is within the proven bound.
            let drift = (y_true - y_quant).abs();
            assert!(
                drift <= bound + 1e-4 * (1.0 + y_true.abs()),
                "trial {trial}: row {r} matvec drift {drift} exceeds bound {bound}"
            );
        }

        cases += 1;
    }

    assert_eq!(cases, 300, "all random trials must run");
}

#[test]
fn degenerate_inputs_are_safe() {
    // All-zero matrix: alpha = 0, everything decodes to Zero, matmul is all zeros.
    let q = QuantizedTernaryMatrix::quantize(3, 4, &[0.0f32; 12]).expect("quantize zeros");
    assert_eq!(q.alpha, 0.0);
    for idx in 0..12 {
        assert_eq!(q.get_value(idx), TernaryValue::Zero);
    }
    let y = q
        .matmul(&[1.0, 2.0, 3.0, 4.0], Backend::Cpu)
        .expect("matmul");
    assert!(y.iter().all(|&v| v == 0.0));

    // Single element.
    let q1 = QuantizedTernaryMatrix::quantize(1, 1, &[7.0]).expect("1x1");
    assert_eq!(q1.alpha, 7.0);
    assert_eq!(q1.get_value(0), TernaryValue::PosOne);
    assert_eq!(q1.matmul_cpu(&[2.0])[0], 14.0);

    // Length mismatch fails closed.
    assert!(QuantizedTernaryMatrix::quantize(2, 2, &[1.0, 2.0, 3.0]).is_err());
    // Zero dimensions fail closed.
    assert!(QuantizedTernaryMatrix::quantize(0, 4, &[]).is_err());
}
