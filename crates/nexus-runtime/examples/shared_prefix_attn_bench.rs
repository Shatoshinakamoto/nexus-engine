//! shared_prefix_attn_bench.rs -- measure-before-build for "shared-prefix attention tiles" (arena NX-15 compute
//! half): would reading a shared KV page once for several queries speed up batched decode?
//!
//! Purpose: times the engine's attention kernel (`gqa_attention_step_paged_ext`, SmolLM2-135M geometry) per query
//! in two layouts with the same work: (a) shared: 8 queries in a row over the SAME pages of each layer (what a
//! batch of 8 requests sharing a prompt does today), (b) distinct: 8 queries each over its OWN pages (8x the KV
//! bytes). If (a) is not much faster than (b), page reads are not the bottleneck and tiles cannot reach their
//! +10% served-throughput gate. Inputs: optional context length (64..=8192, default 1400). Output: JSON.
//! Security: bounded arguments (CWE-20, CWE-400); synthetic data only; no files or network; no unsafe.
//! Attribution: Arena `arena-nexus-engine` NX-15 / ch.10 (shared-prefix attention tiles).

use nexus_ternary_kernels::{gqa_attention_step_paged_ext, AttentionOptions};
use std::time::Instant;

const PAGE: usize = 16;
const LAYERS: usize = 30;
const BATCH: usize = 8;
const N_Q: usize = 9;
const N_KV: usize = 3;
const HD: usize = 64;

fn pages(seed: usize, seq: usize) -> Vec<Vec<f32>> {
    let stride = N_KV * HD;
    (0..seq.div_ceil(PAGE))
        .map(|p| {
            (0..PAGE * stride)
                .map(|i| (((seed * 131 + p * 17 + i * 7) % 29) as f32 - 14.0) * 0.03)
                .collect()
        })
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let seq: usize = std::env::args()
        .nth(1)
        .map_or(Ok(1400), |s| s.parse())?
        .clamp(64, 8192);
    let q: Vec<f32> = (0..N_Q * HD)
        .map(|i| ((i % 13) as f32 - 6.0) * 0.05)
        .collect();
    let mut out = vec![0.0f32; N_Q * HD];
    // Per layer: one shared K/V page set; per (layer, request): a distinct set.
    let shared: Vec<(Vec<Vec<f32>>, Vec<Vec<f32>>)> = (0..LAYERS)
        .map(|l| (pages(l, seq), pages(l + 1000, seq)))
        .collect();
    let distinct: Vec<(Vec<Vec<f32>>, Vec<Vec<f32>>)> = (0..LAYERS * BATCH)
        .map(|l| (pages(l + 2000, seq), pages(l + 9000, seq)))
        .collect();
    let run = |sets: &dyn Fn(usize, usize) -> usize,
               store: &[(Vec<Vec<f32>>, Vec<Vec<f32>>)],
               out: &mut [f32]|
     -> Result<f64, Box<dyn std::error::Error>> {
        let reps = 5;
        let t = Instant::now();
        for _ in 0..reps {
            for l in 0..LAYERS {
                for b in 0..BATCH {
                    let (k, v) = &store[sets(l, b)];
                    let kp: Vec<&[f32]> = k.iter().map(|x| x.as_slice()).collect();
                    let vp: Vec<&[f32]> = v.iter().map(|x| x.as_slice()).collect();
                    gqa_attention_step_paged_ext(
                        &q,
                        &kp,
                        &vp,
                        PAGE,
                        seq,
                        N_Q,
                        N_KV,
                        HD,
                        AttentionOptions::default(),
                        out,
                    )?;
                }
            }
        }
        Ok(t.elapsed().as_nanos() as f64 / (reps * LAYERS * BATCH) as f64)
    };
    // Warm both.
    run(&|l, _| l, &shared, &mut out)?;
    run(&|l, b| l * BATCH + b, &distinct, &mut out)?;
    let mut s = Vec::new();
    let mut d = Vec::new();
    for _ in 0..3 {
        s.push(run(&|l, _| l, &shared, &mut out)?);
        d.push(run(&|l, b| l * BATCH + b, &distinct, &mut out)?);
    }
    s.sort_by(f64::total_cmp);
    d.sort_by(f64::total_cmp);
    let kv_mb = |sets: usize| (sets * 2 * seq * N_KV * HD * 4) as f64 / 1e6;
    println!(
        "{}",
        serde_json::json!({
            "seq": seq, "layers": LAYERS, "batch": BATCH,
            "shared_ns_per_query": s[1].round(), "distinct_ns_per_query": d[1].round(),
            "shared_speedup": (d[1] / s[1] * 1000.0).round() / 1000.0,
            "kv_mb_shared": kv_mb(LAYERS), "kv_mb_distinct": kv_mb(LAYERS * BATCH),
        })
    );
    Ok(())
}
