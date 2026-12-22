//! BSL-16 study tool (Basalt plan, wave 5): how close the compressed KV formats stay to the exact f32 cache.
//!
//! For each format (`f32`, `f16`, `int8c`, `k8v5`) the tool prefills the first `prefix` tokens of a text file, then
//! feeds the next `forced` tokens one at a time (teacher forcing) so every forced step attends over the stored,
//! compressed history. At each forced step it compares the next-token distribution with the f32 run: mean and p99
//! KL divergence (nats), top-1 agreement, the largest logit difference relative to the logit range, the KV bytes held
//! at the end, and the time of the prefill and of each forced step. Same text and positions for every format.
//!
//! Usage: `cargo run --release -p nexus-runtime --example bsl16_kv_fidelity -- <model> <text file> [prefix] [forced]`
//!
//! Security: read-only use of a local model and text file the caller names; the text is capped at 256 KiB and
//! tokenized with the model's own tokenizer (no parsing beyond that); prefix and forced lengths are clamped
//! (CWE-400). Writes only to stdout. Attribution: K8V5 layout from Basalt (Jesus Gulfo, MIT), see `kv_store.rs`.
use nexus_runtime::kv_store::KvStore;
use nexus_runtime::NexusEngine;

/// Softmax in f64 for a stable KL (logits can be large).
fn softmax(l: &[f32]) -> Vec<f64> {
    let m = l.iter().fold(f32::NEG_INFINITY, |a, &b| a.max(b)) as f64;
    let e: Vec<f64> = l.iter().map(|&x| (x as f64 - m).exp()).collect();
    let s: f64 = e.iter().sum();
    e.into_iter().map(|x| x / s).collect()
}

fn argmax(l: &[f32]) -> usize {
    l.iter()
        .enumerate()
        .fold(
            (0, f32::NEG_INFINITY),
            |b, (i, &x)| if x > b.1 { (i, x) } else { b },
        )
        .0
}

/// One format's result: the logits of every forced step, the KV bytes at the end, prefill seconds and the mean
/// milliseconds per forced step.
struct Run {
    logits: Vec<Vec<f32>>,
    bytes: usize,
    prefill_s: f64,
    step_ms: f64,
}

/// Teacher-forced logits for positions `prefix..prefix + forced` with the engine's current KV format.
fn run(engine: &NexusEngine, ids: &[u32], prefix: usize, forced: usize) -> Run {
    let mut st = engine.new_state().expect("state");
    let t0 = std::time::Instant::now();
    engine
        .forward_chain(&ids[..prefix], 0, &mut st, false)
        .expect("prefill");
    let prefill_s = t0.elapsed().as_secs_f64();
    let t0 = std::time::Instant::now();
    let mut out = Vec::with_capacity(forced);
    for (i, &t) in ids[prefix..prefix + forced].iter().enumerate() {
        out.push(engine.forward_token(t, prefix + i, &mut st).expect("token"));
    }
    let step_ms = t0.elapsed().as_secs_f64() * 1e3 / forced as f64;
    let bytes = st
        .kv_caches
        .iter()
        .flatten()
        .map(|c| c.memory_bytes())
        .sum();
    Run {
        logits: out,
        bytes,
        prefill_s,
        step_ms,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (model, text) = match (args.get(1), args.get(2)) {
        (Some(m), Some(t)) => (m, t),
        _ => panic!("usage: bsl16_kv_fidelity <model> <text file> [prefix] [forced]"),
    };
    let prefix: usize = args
        .get(3)
        .and_then(|v| v.parse().ok())
        .unwrap_or(512)
        .clamp(16, 8192);
    let forced: usize = args
        .get(4)
        .and_then(|v| v.parse().ok())
        .unwrap_or(128)
        .clamp(1, 2048);
    let raw = std::fs::read(text).expect("text");
    // SECURITY: bounded input; invalid UTF-8 is replaced, never trusted as structure.
    let raw = String::from_utf8_lossy(&raw[..raw.len().min(256 * 1024)]).into_owned();
    let engine = NexusEngine::load(
        std::path::Path::new(model),
        Some((prefix + forced + 8) as u64),
    )
    .expect("load");
    let ids = engine.prompt_token_ids(&raw).expect("ids");
    assert!(
        ids.len() >= prefix + forced,
        "text has {} tokens, need {}",
        ids.len(),
        prefix + forced
    );
    engine.set_kv_store(KvStore::F32);
    // An untimed first pass pages the weights in, so the f32 row is not charged for the disk.
    run(&engine, &ids, prefix, forced);
    let base = run(&engine, &ids, prefix, forced);
    println!(
        "format  kv_bytes   vs_f32  mean_kl     p99_kl      top1   max_rel   prefill_s  ms_step"
    );
    println!(
        "f32     {:<10} 1.000   0           0           1.000  0         {:<10.2} {:.2}",
        base.bytes, base.prefill_s, base.step_ms
    );
    for store in [KvStore::F16, KvStore::Int8Centered, KvStore::K8V5] {
        engine.set_kv_store(store);
        let got = run(&engine, &ids, prefix, forced);
        let mut kls = Vec::with_capacity(forced);
        let mut agree = 0usize;
        let mut max_rel = 0f32;
        for (b, g) in base.logits.iter().zip(&got.logits) {
            let (p, q) = (softmax(b), softmax(g));
            let kl: f64 = p
                .iter()
                .zip(&q)
                .filter(|(a, _)| **a > 0.0)
                .map(|(a, c)| a * (a / c.max(1e-300)).ln())
                .sum();
            kls.push(kl.max(0.0));
            let hi = b.iter().fold(f32::NEG_INFINITY, |m, &x| m.max(x));
            let lo = b.iter().fold(f32::INFINITY, |m, &x| m.min(x));
            let d = b.iter().zip(g).fold(0f32, |m, (x, y)| m.max((x - y).abs()));
            max_rel = max_rel.max(d / (hi - lo));
            agree += usize::from(argmax(b) == argmax(g));
        }
        let mean = kls.iter().sum::<f64>() / kls.len() as f64;
        kls.sort_by(|a, b| a.total_cmp(b));
        let p99 = kls[(kls.len() * 99 / 100).min(kls.len() - 1)];
        println!(
            "{:<7} {:<10} {:.3}   {mean:<11.6} {p99:<11.6} {:.3}  {max_rel:<9.5} {:<10.2} {:.2}",
            store.name(),
            got.bytes,
            got.bytes as f64 / base.bytes as f64,
            agree as f64 / forced as f64,
            got.prefill_s,
            got.step_ms
        );
    }
}
