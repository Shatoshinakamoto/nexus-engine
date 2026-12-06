// scripts/real/ar03_alloc_bench.rs -- standalone microbench (build: rustc -O scripts/real/ar03_alloc_bench.rs -o /tmp/ar03).
// Security: no input, no I/O beyond stdout.
// Microbench for AR-03: cost of the per-layer attention allocations (2 page-slice Vecs of pointers, one scores
// Vec of seq_len f32, one attn_out Vec of q_dim f32) per decode token, for Qwen2.5-0.5B (24 layers, q_dim 896)
// and SmolLM2-135M (30 layers, q_dim 576) at 1,200 cached tokens.
use std::hint::black_box;
use std::time::Instant;
fn main() {
    for (name, layers, q_dim, seq) in [("qwen0.5b", 24usize, 896usize, 1200usize), ("smollm2", 30, 576, 1200)] {
        let pages = seq.div_ceil(16);
        let iters = 20000;
        let t = Instant::now();
        for _ in 0..iters {
            for _ in 0..layers {
                let a: Vec<&[f32]> = Vec::with_capacity(pages);
                let b: Vec<&[f32]> = Vec::with_capacity(pages);
                let s = vec![0.0f32; seq];
                let o = vec![0.0f32; q_dim];
                black_box((&a, &b, &s, &o));
            }
        }
        let per_token_us = t.elapsed().as_secs_f64() * 1e6 / iters as f64;
        println!("{{\"model\":\"{name}\",\"alloc_us_per_token\":{per_token_us:.2}}}");
    }
}
