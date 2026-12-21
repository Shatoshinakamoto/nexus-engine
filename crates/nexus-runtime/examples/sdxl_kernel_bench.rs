//! PRC-20 speed work (TEST TOOLING, not shipped): times candle's 3x3 conv2d against an im2col + one-matmul conv
//! and the U-Net's attention against cheaper variants, on SDXL 512 px shapes (batch 2). Random inputs, no files.
//! Usage: `sdxl_kernel_bench [reps=3]`. Prints candle vs NEXUS (sd_blocks/fast.rs) timings and max differences.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
use std::time::Instant;

use candle_core::{DType, Device, Result, Tensor, D};

fn best<F: FnMut() -> Result<Tensor>>(reps: usize, mut f: F) -> Result<(f64, Tensor)> {
    let mut b = f64::MAX;
    let mut out = f()?; // warm-up
    for _ in 0..reps {
        let t = Instant::now();
        out = f()?;
        b = b.min(t.elapsed().as_secs_f64());
    }
    Ok((b, out))
}

/// im2col conv: 9 shifted views of the zero-padded input stacked on the channel axis, one matmul with the kernel
/// re-laid as [c_out, (kh, kw, c_in)].
fn conv3_im2col(x: &Tensor, wk: &Tensor, b: &Tensor) -> Result<Tensor> {
    let (n, c, h, w) = x.dims4()?;
    let xp = x.pad_with_zeros(2, 1, 1)?.pad_with_zeros(3, 1, 1)?;
    let mut parts = Vec::with_capacity(9);
    for kh in 0..3 {
        for kw in 0..3 {
            parts.push(xp.narrow(2, kh, h)?.narrow(3, kw, w)?);
        }
    }
    let cols = Tensor::cat(&parts, 1)?.reshape((n, 9 * c, h * w))?;
    let co = wk.dim(0)?;
    wk.broadcast_matmul(&cols)?
        .reshape((n, co, h, w))?
        .broadcast_add(&b.reshape((1, co, 1, 1))?)
}

fn main() -> Result<()> {
    let reps: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let dev = Device::Cpu;
    println!("threads {}", candle_core::utils::get_num_threads());
    for &(c, s) in &[(320usize, 64usize), (640, 32), (1280, 16)] {
        let x = Tensor::randn(0f32, 1.0, (2, c, s, s), &dev)?;
        let w = (Tensor::randn(0f32, 1.0, (c, c, 3, 3), &dev)? * 0.02)?;
        let b = Tensor::randn(0f32, 1.0, c, &dev)?;
        let (t0, y0) = best(reps, || {
            x.conv2d(&w, 1, 1, 1, 1)?
                .broadcast_add(&b.reshape((1, c, 1, 1))?)
        })?;
        let wk = w.permute((0, 2, 3, 1))?.reshape((c, 9 * c))?.contiguous()?;
        let (t1, y1) = best(reps, || conv3_im2col(&x, &wk, &b))?;
        let d = (y0 - y1)?.abs()?.max_all()?.to_scalar::<f32>()?;
        println!("conv3x3 c={c} s={s}: candle {t0:.4} s  im2col {t1:.4} s  max|d| {d:.2e}");
        let cols = {
            let xp = x.pad_with_zeros(2, 1, 1)?.pad_with_zeros(3, 1, 1)?;
            let mut parts = vec![];
            for kh in 0..3 {
                for kw in 0..3 {
                    parts.push(xp.narrow(2, kh, s)?.narrow(3, kw, s)?);
                }
            }
            Tensor::cat(&parts, 1)?.reshape((2, 9 * c, s * s))?
        };
        let (tc, _) = best(reps, || {
            let xp = x.pad_with_zeros(2, 1, 1)?.pad_with_zeros(3, 1, 1)?;
            let mut parts = vec![];
            for kh in 0..3 {
                for kw in 0..3 {
                    parts.push(xp.narrow(2, kh, s)?.narrow(3, kw, s)?);
                }
            }
            Tensor::cat(&parts, 1)
        })?;
        let (tm, _) = best(reps, || wk.broadcast_matmul(&cols))?;
        let c0 = cols.get(0)?.contiguous()?;
        let (tm1, _) = best(reps, || wk.matmul(&c0))?;
        // NHWC-style: [B*HW, 9C] x [9C, Cout]
        let cols_t = cols
            .transpose(1, 2)?
            .contiguous()?
            .reshape((2 * s * s, 9 * c))?;
        let wkt = wk.t()?.contiguous()?;
        let (tn, _) = best(reps, || cols_t.matmul(&wkt))?;
        let (tn2, _) = best(reps, || cols_t.matmul(&wk.t()?))?;
        let fl = 2.0 * (2 * s * s * 9 * c * c) as f64 / 1e9;
        println!("   cat {tc:.4}  mm {tm:.4} ({:.0} GF/s)  mm one batch {tm1:.4}  nhwc mm {tn:.4} ({:.0} GF/s)  nhwc mm w.t {tn2:.4}", fl / tm, fl / tn);
    }
    // Attention: SDXL 1280-wide self-attention at 32x32 (heads 20, d 64) and 640 at 32x32 (10 heads).
    for &(heads, seq, kv) in &[
        (10usize, 1024usize, 1024usize),
        (20, 256, 256),
        (10, 1024, 77),
    ] {
        let d = 64usize;
        let q = Tensor::randn(0f32, 1.0, (2 * heads, seq, d), &dev)?;
        let k = Tensor::randn(0f32, 1.0, (2 * heads, kv, d), &dev)?;
        let v = Tensor::randn(0f32, 1.0, (2 * heads, kv, d), &dev)?;
        let scale = 1.0 / (d as f64).sqrt();
        let (t0, y0) = best(reps, || {
            let a = (q.matmul(&k.t()?)? * scale)?;
            candle_nn::ops::softmax_last_dim(&a)?.matmul(&v)
        })?;
        let (t1, y1) = best(reps, || {
            let a = (&q * scale)?.matmul(&k.t()?)?;
            candle_nn::ops::softmax_last_dim(&a)?.matmul(&v)
        })?;
        let kt = k.t()?.contiguous()?;
        let (t2, _) = best(reps, || {
            let a = (&q * scale)?.matmul(&kt)?;
            candle_nn::ops::softmax_last_dim(&a)?.matmul(&v)
        })?;
        let (q3, k3, v3) = (
            q.reshape((2, heads, seq, d))?
                .transpose(1, 2)?
                .reshape((2, seq, heads * d))?
                .contiguous()?,
            k.reshape((2, heads, kv, d))?
                .transpose(1, 2)?
                .reshape((2, kv, heads * d))?
                .contiguous()?,
            v.reshape((2, heads, kv, d))?
                .transpose(1, 2)?
                .reshape((2, kv, heads * d))?
                .contiguous()?,
        );
        let (t3, y3) = best(reps, || {
            nexus_runtime::sd_blocks::fast::attention(&q3, &k3, &v3, heads, scale)
        })?;
        let y0h = y0
            .reshape((2, heads, seq, d))?
            .transpose(1, 2)?
            .reshape((2, seq, heads * d))?;
        println!(
            "   fast vs base max|d| {:.2e}  sum fast {:.4} base {:.4}",
            (&y3 - &y0h)?.abs()?.max_all()?.to_scalar::<f32>()?,
            y3.sum_all()?.to_scalar::<f32>()?,
            y0h.sum_all()?.to_scalar::<f32>()?
        );
        let t50 = Instant::now();
        let mut acc = 0f32;
        for _ in 0..20 {
            let y = nexus_runtime::sd_blocks::fast::attention(&q3, &k3, &v3, heads, scale)?;
            acc += y.sum_all()?.to_scalar::<f32>()?;
        }
        println!(
            "   20 calls {:.4} s (acc {acc})",
            t50.elapsed().as_secs_f64()
        );
        let q10 = (&q3 * 12.0)?;
        let (t10, _) = best(reps, || {
            nexus_runtime::sd_blocks::fast::attention(&q10, &k3, &v3, heads, scale)
        })?;
        let qh10 = (&q * 12.0)?;
        let (tb10, _) = best(reps, || {
            let a = (&qh10 * scale)?.matmul(&k.t()?)?;
            candle_nn::ops::softmax_last_dim(&a)?.matmul(&v)
        })?;
        println!("   peaky scores (q x12): fast {t10:.4}  candle {tb10:.4}");
        let mut buf: Vec<f32> = (0..2 * heads * seq * kv)
            .map(|i| (i % 97) as f32 * -0.01)
            .collect();
        let te = Instant::now();
        {
            use rayon::prelude::*;
            buf.par_chunks_mut(4096)
                .for_each(|c| c.iter_mut().for_each(|x| *x = x.exp()));
        }
        let te = te.elapsed().as_secs_f64();
        let ts = Instant::now();
        {
            use rayon::prelude::*;
            buf.par_chunks_mut(kv * 64)
                .for_each(|c| nexus_runtime::sd_blocks::fast::softmax_rows(c, kv));
        }
        println!(
            "   nexus softmax over all scores, 4 threads: {:.4}",
            ts.elapsed().as_secs_f64()
        );
        println!(
            "   nexus fast attention {t3:.4}  (exp alone over all scores, 4 threads: {te:.4})"
        );
        let dd = (y0 - y1)?.abs()?.max_all()?.to_scalar::<f32>()?;
        println!("attn h={heads} q={seq} kv={kv}: base {t0:.4}  qscale {t1:.4}  kT-contig {t2:.4}  max|d| {dd:.2e}");
    }
    // Linear: 1280 -> 10240 (GEGLU proj) on 2x1024 tokens and 1280->1280.
    for &(m, k, n) in &[
        (2048usize, 640usize, 5120usize),
        (512, 1280, 10240),
        (2048, 640, 640),
    ] {
        let x = Tensor::randn(0f32, 1.0, (2, m / 2, k), &dev)?;
        let w = Tensor::randn(0f32, 1.0, (n, k), &dev)?;
        let (t0, _) = best(reps, || x.broadcast_matmul(&w.t()?))?;
        let wt = w.t()?.contiguous()?;
        let (t1, _) = best(reps, || x.broadcast_matmul(&wt))?;
        let (t2, _) = best(reps, || x.reshape((m, k))?.matmul(&w.t()?))?;
        let flops = 2.0 * (m * k * n) as f64 / 1e9;
        println!(
            "linear m={m} k={k} n={n}: bcast(w.t) {t0:.4} ({:.0} GF/s)  bcast(wT contig) {t1:.4}  2d(w.t) {t2:.4}",
            flops / t0
        );
    }
    let _ = DType::F32;
    let _ = D::Minus1;
    Ok(())
}
