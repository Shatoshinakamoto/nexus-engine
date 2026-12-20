//! tile_attn_lab.rs -- lab for shared-prefix attention tiles (arena NX-15 compute half), measure-before-build.
//!
//! Purpose: B queries (a batch of requests sharing a prompt) attend over the SAME pages of each layer. Today each
//! query walks all keys and values on its own. A tiled loop walks the keys/values in chunks of C tokens and lets
//! every query use a chunk while it is in L1. Per query the arithmetic and the order over tokens are unchanged, so
//! the outputs are bit-identical (checked here). Both loops use the same public dot product, so the speed ratio
//! isolates the memory-reuse effect. Inputs: context (64..=16384, default 4096), chunk C (8..=1024, default 64).
//! Output: JSON. Security: bounded arguments (CWE-20, CWE-400); synthetic data; no files or network; no unsafe.
//! Attribution: Arena `arena-nexus-engine` NX-15 / ch.10.

use nexus_ternary_kernels::simd::dot_f32_dispatch;
use nexus_ternary_kernels::softmax_inplace;
use std::time::Instant;

const LAYERS: usize = 30;
const B: usize = 8;
const N_Q: usize = 9;
const N_KV: usize = 3;
const HD: usize = 64;

fn rows(seed: usize, seq: usize) -> Vec<f32> {
    (0..seq * N_KV * HD)
        .map(|i| (((seed * 131 + i * 7) % 29) as f32 - 14.0) * 0.03)
        .collect()
}

/// One query head over keys/values of KV head `kvh` (contiguous rows of stride N_KV*HD), per-query loop.
fn per_query(
    qs: &[Vec<f32>],
    k: &[f32],
    v: &[f32],
    seq: usize,
    out: &mut [Vec<f32>],
    sc: &mut [f32],
) {
    let stride = N_KV * HD;
    let scale = 1.0 / (HD as f32).sqrt();
    for (q, o) in qs.iter().zip(out.iter_mut()) {
        for h in 0..N_Q {
            let kvh = h / (N_Q / N_KV);
            let qh = &q[h * HD..(h + 1) * HD];
            for t in 0..seq {
                sc[t] = dot_f32_dispatch(qh, &k[t * stride + kvh * HD..t * stride + kvh * HD + HD])
                    * scale;
            }
            softmax_inplace(&mut sc[..seq]);
            let oh = &mut o[h * HD..(h + 1) * HD];
            oh.fill(0.0);
            for t in 0..seq {
                let w = sc[t];
                let vr = &v[t * stride + kvh * HD..t * stride + kvh * HD + HD];
                for d in 0..HD {
                    oh[d] += w * vr[d];
                }
            }
        }
    }
}

/// Same results, tiled: chunk of `c` tokens, every query and head of the group uses it before moving on.
fn tiled(
    qs: &[Vec<f32>],
    k: &[f32],
    v: &[f32],
    seq: usize,
    c: usize,
    out: &mut [Vec<f32>],
    sc: &mut [Vec<f32>],
) {
    let stride = N_KV * HD;
    let scale = 1.0 / (HD as f32).sqrt();
    // sc[b * N_Q + h][t]
    for t0 in (0..seq).step_by(c) {
        let t1 = (t0 + c).min(seq);
        for (b, q) in qs.iter().enumerate() {
            for h in 0..N_Q {
                let kvh = h / (N_Q / N_KV);
                let qh = &q[h * HD..(h + 1) * HD];
                let s = &mut sc[b * N_Q + h];
                for t in t0..t1 {
                    s[t] =
                        dot_f32_dispatch(qh, &k[t * stride + kvh * HD..t * stride + kvh * HD + HD])
                            * scale;
                }
            }
        }
    }
    for s in sc.iter_mut() {
        softmax_inplace(&mut s[..seq]);
    }
    for o in out.iter_mut() {
        o.fill(0.0);
    }
    for t0 in (0..seq).step_by(c) {
        let t1 = (t0 + c).min(seq);
        for (b, o) in out.iter_mut().enumerate() {
            for h in 0..N_Q {
                let kvh = h / (N_Q / N_KV);
                let s = &sc[b * N_Q + h];
                let oh = &mut o[h * HD..(h + 1) * HD];
                for t in t0..t1 {
                    let w = s[t];
                    let vr = &v[t * stride + kvh * HD..t * stride + kvh * HD + HD];
                    for d in 0..HD {
                        oh[d] += w * vr[d];
                    }
                }
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut a = std::env::args().skip(1);
    let seq: usize = a.next().map_or(Ok(4096), |s| s.parse())?.clamp(64, 16384);
    let c: usize = a.next().map_or(Ok(64), |s| s.parse())?.clamp(8, 1024);
    let kv: Vec<(Vec<f32>, Vec<f32>)> = (0..LAYERS)
        .map(|l| (rows(l, seq), rows(l + 500, seq)))
        .collect();
    let qs: Vec<Vec<f32>> = (0..B)
        .map(|b| {
            (0..N_Q * HD)
                .map(|i| (((i + b * 3) % 13) as f32 - 6.0) * 0.05)
                .collect()
        })
        .collect();
    let mut out_a = vec![vec![0.0f32; N_Q * HD]; B];
    let mut out_b = out_a.clone();
    let mut sc = vec![0.0f32; seq];
    let mut sc2 = vec![vec![0.0f32; seq]; B * N_Q];
    // Bit identity on layer 0.
    per_query(&qs, &kv[0].0, &kv[0].1, seq, &mut out_a, &mut sc);
    tiled(&qs, &kv[0].0, &kv[0].1, seq, c, &mut out_b, &mut sc2);
    let same = out_a
        .iter()
        .flatten()
        .zip(out_b.iter().flatten())
        .all(|(x, y)| x.to_bits() == y.to_bits());
    let time = |f: &mut dyn FnMut()| {
        let mut v: Vec<f64> = (0..5)
            .map(|_| {
                let t = Instant::now();
                f();
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        v.sort_by(f64::total_cmp);
        v[2]
    };
    let base_ms = time(&mut || {
        for (k, v) in &kv {
            per_query(&qs, k, v, seq, &mut out_a, &mut sc)
        }
    });
    let tile_ms = time(&mut || {
        for (k, v) in &kv {
            tiled(&qs, k, v, seq, c, &mut out_b, &mut sc2)
        }
    });
    println!(
        "{}",
        serde_json::json!({
            "seq": seq, "chunk": c, "batch": B, "layers": LAYERS, "bit_identical": same,
            "per_query_ms": (base_ms * 100.0).round() / 100.0, "tiled_ms": (tile_ms * 100.0).round() / 100.0,
            "speedup": (base_ms / tile_ms * 1000.0).round() / 1000.0,
        })
    );
    Ok(())
}
