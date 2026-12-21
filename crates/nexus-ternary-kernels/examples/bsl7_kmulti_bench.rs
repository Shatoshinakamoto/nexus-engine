//! BSL-7 kernel timing: multi-input native Q4_K / Q6_K matvec vs one call per input (same bits).
//! Synthetic weights of a Qwen2.5-0.5B MLP shape (4864 x 896) with finite f16 scales; 8 inputs; median of 15.
//! Usage: `cargo run --release -p nexus-ternary-kernels --example bsl7_kmulti_bench`. No I/O beyond stdout.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
use nexus_ternary_kernels::kquant::{
    matvec_q4_k, matvec_q6_k, try_matvec_k_multi, Q4_K_BLOCK_BYTES, Q6_K_BLOCK_BYTES, QK_K,
};
use std::time::Instant;

fn main() {
    // 896 is not a multiple of 256 (K-quant super-block), so the bench uses 1,024 columns.
    let (rows, cols) = (4864usize, 4 * QK_K);
    let mut seed = 0x1234_5678u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for (kind, bb) in [("Q4_K", Q4_K_BLOCK_BYTES), ("Q6_K", Q6_K_BLOCK_BYTES)] {
        let mut data: Vec<u8> = (0..rows * cols / QK_K * bb).map(|_| next() as u8).collect();
        for blk in data.chunks_exact_mut(bb) {
            let (a, b) = if kind == "Q4_K" { (0, 4) } else { (208, 210) };
            for k in (a..b).step_by(2) {
                blk[k + 1] = 0x20;
            }
        }
        for n in [2usize, 4, 8] {
            let xs_own: Vec<Vec<f32>> = (0..n)
                .map(|_| {
                    (0..cols)
                        .map(|_| (next() % 2001) as f32 / 1000.0 - 1.0)
                        .collect()
                })
                .collect();
            let xs: Vec<&[f32]> = xs_own.iter().map(|v| v.as_slice()).collect();
            let mut o = vec![vec![0.0f32; rows]; n];
            let (mut ts, mut tm) = (Vec::new(), Vec::new());
            for _ in 0..15 {
                let t = Instant::now();
                for (x, out) in xs.iter().zip(o.iter_mut()) {
                    if kind == "Q4_K" {
                        matvec_q4_k(rows, cols, &data, x, out).unwrap();
                    } else {
                        matvec_q6_k(rows, cols, &data, x, out).unwrap();
                    }
                }
                ts.push(t.elapsed().as_secs_f64());
                let mut outs: Vec<&mut [f32]> = o.iter_mut().map(|v| v.as_mut_slice()).collect();
                let t = Instant::now();
                try_matvec_k_multi(kind, rows, cols, &data, &xs, &mut outs)
                    .expect("AVX2")
                    .unwrap();
                tm.push(t.elapsed().as_secs_f64());
            }
            ts.sort_by(f64::total_cmp);
            tm.sort_by(f64::total_cmp);
            println!(
                "{kind} n={n}: single {:.3} ms, multi {:.3} ms, speed-up {:.2}x",
                ts[7] * 1e3,
                tm[7] * 1e3,
                ts[7] / tm[7]
            );
        }
    }
}
