// =============================================================================
// File: crates/nexus-runtime/tests/bml1_lowbit_matvec.rs
// Purpose: BML-1 tests for the in-place low-bit matvec kernels (`nexus_runtime::lowbit`): every kind against a
//          "dequantize the whole tensor, then an f64 matvec" reference, the multi-input form against the one-input
//          form (exact bits), embedding-row decoding, and fail-closed size checks.
// Inputs: deterministic pseudo-random block bytes (no files, no network).
// Security: exercises the CWE-125 / CWE-190 / CWE-787 size checks with hostile shapes and lengths.
// Dependencies: nexus-runtime, nexus-ollama (decoders and `LowBitKind`).
// =============================================================================

use nexus_ollama::quant::dequantize;
use nexus_ollama::LowBitKind;
use nexus_runtime::lowbit::{decode_row, matvec_lowbit, matvec_lowbit_multi, MULTI_MAX};

/// Small deterministic generator (xorshift), so failures are reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn f32(&mut self) -> f32 {
        ((self.next() >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) as f32
    }
}

/// f16 bits of a small positive scale, so random blocks decode to finite, realistic weights.
fn f16_bits(v: f32) -> [u8; 2] {
    nexus_ollama::quant::f32_to_f16(v).to_le_bytes()
}

/// Random blocks for `kind`, with the f16 super-block scale fields set to a sane value.
fn random_tensor(kind: LowBitKind, rows: usize, cols: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed);
    let bb = kind.block_bytes();
    let blocks = rows * cols / 256;
    let mut data = vec![0u8; blocks * bb];
    for blk in data.chunks_exact_mut(bb) {
        for b in blk.iter_mut() {
            *b = rng.byte();
        }
        let d = f16_bits(0.01 + 0.02 * (rng.byte() as f32 / 255.0));
        match kind {
            LowBitKind::Q2K => {
                blk[80..82].copy_from_slice(&d);
                blk[82..84].copy_from_slice(&f16_bits(0.005));
            }
            LowBitKind::Q3K => blk[108..110].copy_from_slice(&d),
            // IQ1_M packs its scale in the `scales` bytes; random bits there are clamped by the decoder.
            LowBitKind::Iq1M => {}
            _ => blk[0..2].copy_from_slice(&d),
        }
    }
    data
}

/// Reference: whole-tensor dequantization, then an f64 dot per row.
fn reference(kind: LowBitKind, rows: usize, cols: usize, data: &[u8], x: &[f32]) -> Vec<f64> {
    let w = dequantize(kind.ggml_type(), data, rows * cols).expect("reference dequantize");
    (0..rows)
        .map(|r| {
            w[r * cols..(r + 1) * cols]
                .iter()
                .zip(x)
                .map(|(a, b)| *a as f64 * *b as f64)
                .sum()
        })
        .collect()
}

#[test]
fn every_kind_matches_the_dequantize_reference() {
    let (rows, cols) = (24, 512);
    for (ki, kind) in LowBitKind::ALL.into_iter().enumerate() {
        let data = random_tensor(kind, rows, cols, 0x9E37_79B9 + ki as u64);
        let mut rng = Rng(77 + ki as u64);
        let x: Vec<f32> = (0..cols).map(|_| rng.f32()).collect();
        let mut out = vec![0.0f32; rows];
        matvec_lowbit(kind, rows, cols, &data, &x, &mut out).expect("kernel");
        let want = reference(kind, rows, cols, &data, &x);
        let w = dequantize(kind.ggml_type(), &data, rows * cols).unwrap();
        for r in 0..rows {
            // Bound: f32 rounding of a 512-term sum, scaled by the row's absolute dot.
            let abs: f64 = w[r * cols..(r + 1) * cols]
                .iter()
                .zip(&x)
                .map(|(a, b)| (*a as f64 * *b as f64).abs())
                .sum();
            let err = (out[r] as f64 - want[r]).abs();
            assert!(
                err <= 1e-5 * abs.max(1e-12) + 1e-12,
                "{} row {r}: kernel {} vs reference {} (err {err}, scale {abs})",
                kind.as_str(),
                out[r],
                want[r]
            );
        }
    }
}

#[test]
fn multi_input_gives_the_one_input_bits() {
    let (rows, cols) = (16, 768);
    for (ki, kind) in LowBitKind::ALL.into_iter().enumerate() {
        let data = random_tensor(kind, rows, cols, 1234 + ki as u64);
        let mut rng = Rng(999 + ki as u64);
        let inputs: Vec<Vec<f32>> = (0..MULTI_MAX)
            .map(|_| (0..cols).map(|_| rng.f32()).collect())
            .collect();
        let xs: Vec<&[f32]> = inputs.iter().map(|v| v.as_slice()).collect();
        let mut multi: Vec<Vec<f32>> = vec![vec![0.0; rows]; MULTI_MAX];
        {
            let mut outs: Vec<&mut [f32]> = multi.iter_mut().map(|v| v.as_mut_slice()).collect();
            matvec_lowbit_multi(kind, rows, cols, &data, &xs, &mut outs).expect("multi");
        }
        for (x, m) in inputs.iter().zip(&multi) {
            let mut one = vec![0.0f32; rows];
            matvec_lowbit(kind, rows, cols, &data, x, &mut one).unwrap();
            assert_eq!(
                one.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                m.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
                "{}: multi-input bits differ from one-input bits",
                kind.as_str()
            );
        }
    }
}

#[test]
fn decode_row_matches_whole_tensor_dequantization() {
    let (rows, cols) = (5, 512);
    for (ki, kind) in LowBitKind::ALL.into_iter().enumerate() {
        let data = random_tensor(kind, rows, cols, 55 + ki as u64);
        let whole = dequantize(kind.ggml_type(), &data, rows * cols).unwrap();
        let mut row = vec![0.0f32; cols];
        for r in 0..rows {
            decode_row(kind, rows, cols, &data, r, &mut row).unwrap();
            assert_eq!(
                row,
                whole[r * cols..(r + 1) * cols],
                "{} row {r}",
                kind.as_str()
            );
        }
        assert!(decode_row(kind, rows, cols, &data, rows, &mut row).is_err());
    }
}

#[test]
fn hostile_shapes_and_lengths_fail_closed() {
    let kind = LowBitKind::Iq3S;
    let data = random_tensor(kind, 4, 256, 1);
    let x = vec![0.5f32; 256];
    let mut out = vec![0.0f32; 4];
    // Unaligned columns, zero rows, short data, long data, wrong x, wrong out, overflowing shape.
    assert!(matvec_lowbit(kind, 4, 255, &data, &x[..255], &mut out).is_err());
    assert!(matvec_lowbit(kind, 0, 256, &data, &x, &mut out[..0]).is_err());
    assert!(matvec_lowbit(kind, 4, 256, &data[..data.len() - 1], &x, &mut out).is_err());
    let mut longer = data.clone();
    longer.push(0);
    assert!(matvec_lowbit(kind, 4, 256, &longer, &x, &mut out).is_err());
    assert!(matvec_lowbit(kind, 4, 256, &data, &x[..128], &mut out).is_err());
    assert!(matvec_lowbit(kind, 4, 256, &data, &x, &mut out[..3]).is_err());
    assert!(matvec_lowbit(kind, usize::MAX, usize::MAX - 255, &data, &x, &mut out).is_err());
    // Multi: none, too many, mismatched counts.
    let xs: Vec<&[f32]> = vec![&x; MULTI_MAX + 1];
    let mut bufs = vec![vec![0.0f32; 4]; MULTI_MAX + 1];
    let mut outs: Vec<&mut [f32]> = bufs.iter_mut().map(|v| v.as_mut_slice()).collect();
    assert!(matvec_lowbit_multi(kind, 4, 256, &data, &xs, &mut outs).is_err());
    assert!(matvec_lowbit_multi(kind, 4, 256, &data, &xs[..0], &mut outs[..0]).is_err());
    assert!(matvec_lowbit_multi(kind, 4, 256, &data, &xs[..2], &mut outs[..3]).is_err());
}

#[test]
fn kinds_report_the_ggml_block_geometry() {
    let expect = [
        (LowBitKind::Q2K, 84),
        (LowBitKind::Q3K, 110),
        (LowBitKind::Iq1S, 50),
        (LowBitKind::Iq1M, 56),
        (LowBitKind::Iq2Xxs, 66),
        (LowBitKind::Iq2Xs, 74),
        (LowBitKind::Iq2S, 82),
        (LowBitKind::Iq3Xxs, 98),
        (LowBitKind::Iq3S, 110),
        (LowBitKind::Iq4Xs, 136),
    ];
    for (k, bytes) in expect {
        assert_eq!(k.block_bytes(), bytes, "{}", k.as_str());
        assert_eq!(k.block_elems(), 256);
        assert_eq!(LowBitKind::from_ggml(k.ggml_type()), Some(k));
    }
    assert_eq!(
        LowBitKind::from_ggml(nexus_ollama::quant::GgmlType::Q4_K),
        None
    );
}

/// The kernel's documented arithmetic, written out: decode, then 8 fixed lanes (weight `c` goes to lane `c % 8`),
/// plain multiply then add, then the fixed pairwise reduction.
fn lane_reference(w: &[f32], x: &[f32]) -> f32 {
    let mut acc = [0.0f32; 8];
    for (wc, xc) in w.as_chunks::<8>().0.iter().zip(x.as_chunks::<8>().0) {
        for l in 0..8 {
            acc[l] += wc[l] * xc[l];
        }
    }
    ((acc[0] + acc[4]) + (acc[1] + acc[5])) + ((acc[2] + acc[6]) + (acc[3] + acc[7]))
}

/// Every kind, on whatever path this CPU takes (AVX2 group kernels on x86-64 with AVX2), gives EXACTLY the bits of
/// the written-out arithmetic over the oracle-checked decoder's weights: the fused kernels change speed, not results.
#[test]
fn kernels_give_the_bits_of_decode_then_lanes() {
    let (rows, cols) = (12, 1024);
    for (ki, kind) in LowBitKind::ALL.into_iter().enumerate() {
        let data = random_tensor(kind, rows, cols, 4242 + ki as u64);
        let w = dequantize(kind.ggml_type(), &data, rows * cols).unwrap();
        let mut rng = Rng(31 + ki as u64);
        let x: Vec<f32> = (0..cols).map(|_| rng.f32()).collect();
        let mut out = vec![0.0f32; rows];
        matvec_lowbit(kind, rows, cols, &data, &x, &mut out).unwrap();
        for r in 0..rows {
            let want = lane_reference(&w[r * cols..(r + 1) * cols], &x);
            assert_eq!(
                out[r].to_bits(),
                want.to_bits(),
                "{} row {r}: {} vs {want}",
                kind.as_str(),
                out[r]
            );
        }
    }
}

/// BML-1b: the same exact-bits check with hostile block bytes. Every byte of every block is random, including the f16
/// scales (zero, subnormal, negative, huge, infinite, NaN), for an odd row count (the kernel runs rows in pairs, then
/// the odd one) and for 1 to 8 inputs. A NaN only has to stay a NaN: its payload is not defined by the language.
#[test]
fn raw_random_blocks_give_the_decoder_bits_for_any_rows_and_inputs() {
    let same = |a: f32, b: f32| a.to_bits() == b.to_bits() || (a.is_nan() && b.is_nan());
    let (rows, cols) = (63, 512);
    for (ki, kind) in LowBitKind::ALL.into_iter().enumerate() {
        let mut rng = Rng(0xB31B + ki as u64);
        let data: Vec<u8> = (0..rows * cols / 256 * kind.block_bytes())
            .map(|_| rng.byte())
            .collect();
        let w = dequantize(kind.ggml_type(), &data, rows * cols).unwrap();
        let inputs: Vec<Vec<f32>> = (0..MULTI_MAX)
            .map(|_| (0..cols).map(|_| rng.f32()).collect())
            .collect();
        let want: Vec<Vec<f32>> = inputs
            .iter()
            .map(|x| w.chunks_exact(cols).map(|r| lane_reference(r, x)).collect())
            .collect();
        assert!(want[0].iter().filter(|v| v.is_finite()).count() > rows / 2);
        for r in [1, 2, 3, rows] {
            let packed = &data[..r * cols / 256 * kind.block_bytes()];
            let mut out = vec![0.0f32; r];
            matvec_lowbit(kind, r, cols, packed, &inputs[0], &mut out).unwrap();
            for (ri, (a, b)) in out.iter().zip(&want[0]).enumerate() {
                assert!(
                    same(*a, *b),
                    "{} row {ri} of {r}: {a} vs {b}",
                    kind.as_str()
                );
            }
        }
        for n in 1..=MULTI_MAX {
            let xs: Vec<&[f32]> = inputs[..n].iter().map(|v| v.as_slice()).collect();
            let mut got = vec![vec![0.0f32; rows]; n];
            let mut outs: Vec<&mut [f32]> = got.iter_mut().map(|v| v.as_mut_slice()).collect();
            matvec_lowbit_multi(kind, rows, cols, &data, &xs, &mut outs).unwrap();
            for (i, (g, e)) in got.iter().zip(&want).enumerate() {
                for (ri, (a, b)) in g.iter().zip(e).enumerate() {
                    assert!(
                        same(*a, *b),
                        "{} input {i} of {n}, row {ri}: {a} vs {b}",
                        kind.as_str()
                    );
                }
            }
        }
    }
}

/// `iq_groups` rebuilds exactly the weights of the oracle-checked block decoder (IQ2 and IQ3 kinds).
#[test]
fn iq_groups_rebuild_the_decoder_weights() {
    use nexus_ollama::iq_dequant::{dequantize_iq_block, iq_groups, IqGroup, IqQuantKind};
    let kinds = [
        (LowBitKind::Iq2Xxs, IqQuantKind::Iq2Xxs),
        (LowBitKind::Iq2Xs, IqQuantKind::Iq2Xs),
        (LowBitKind::Iq2S, IqQuantKind::Iq2S),
        (LowBitKind::Iq3Xxs, IqQuantKind::Iq3Xxs),
        (LowBitKind::Iq3S, IqQuantKind::Iq3S),
    ];
    for (lk, ik) in kinds {
        let data = random_tensor(lk, 1, 256 * 6, 9 + lk.block_bytes() as u64);
        for blk in data.chunks_exact(lk.block_bytes()) {
            let mut want = vec![0.0f32; 256];
            dequantize_iq_block(ik, blk, &mut want).unwrap();
            let mut g = [IqGroup::default(); 32];
            assert!(iq_groups(ik, blk, &mut g).unwrap());
            for (gi, grp) in g.iter().enumerate() {
                for j in 0..8 {
                    let mut v = grp.scale * grp.grid.to_le_bytes()[j] as f32;
                    if grp.signs & (1 << j) != 0 {
                        v = -v;
                    }
                    assert_eq!(
                        v.to_bits(),
                        want[gi * 8 + j].to_bits(),
                        "{ik:?} group {gi} lane {j}"
                    );
                }
            }
            assert!(iq_groups(ik, &blk[1..], &mut g).is_err());
        }
    }
    // Formats without a group form say so instead of guessing.
    let mut g = [IqGroup::default(); 32];
    assert!(!iq_groups(IqQuantKind::Iq4Xs, &[0u8; 136], &mut g).unwrap());
}

/// Timing lab (ignored by default): one-input kernel speed per kind on a 1536 x 8960 matrix (a Qwen 1.5B FFN).
/// `cargo test --release -p nexus-runtime --test bml1_lowbit_matvec -- --ignored --nocapture`
#[test]
#[ignore]
fn lab_kernel_speed() {
    let (rows, cols) = (1536, 8960 / 256 * 256);
    for kind in LowBitKind::ALL {
        let data = random_tensor(kind, rows, cols, 7);
        let x = vec![0.25f32; cols];
        let mut out = vec![0.0f32; rows];
        matvec_lowbit(kind, rows, cols, &data, &x, &mut out).unwrap();
        let t = std::time::Instant::now();
        let reps = 5;
        for _ in 0..reps {
            matvec_lowbit(kind, rows, cols, &data, &x, &mut out).unwrap();
        }
        let per = t.elapsed().as_secs_f64() / reps as f64;
        eprintln!(
            "{:8} {:7.2} ms/matvec  {:6.2} Gweights/s  {:5.2} GB/s packed",
            kind.as_str(),
            per * 1e3,
            (rows * cols) as f64 / per / 1e9,
            data.len() as f64 / per / 1e9
        );
        // The batched form (prefill chunks, verify windows): 8 inputs, each weight rebuilt once.
        let xs = vec![x.as_slice(); MULTI_MAX];
        let mut bufs = vec![vec![0.0f32; rows]; MULTI_MAX];
        let mut outs: Vec<&mut [f32]> = bufs.iter_mut().map(|v| v.as_mut_slice()).collect();
        let t = std::time::Instant::now();
        for _ in 0..reps {
            matvec_lowbit_multi(kind, rows, cols, &data, &xs, &mut outs).unwrap();
        }
        let per = t.elapsed().as_secs_f64() / reps as f64;
        eprintln!(
            "         {MULTI_MAX} inputs at once: {:6.2} G weight-products/s in total",
            (MULTI_MAX * rows * cols) as f64 / per / 1e9
        );
    }
}
