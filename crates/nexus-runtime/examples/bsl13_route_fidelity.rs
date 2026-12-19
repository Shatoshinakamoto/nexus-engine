//! BSL-13 study tool (Basalt plan, wave 5): how far the lossy route tail skip moves a MoE model's next-token
//! distribution in its worst case (every expert treated as missing, `Residency::None`).
//!
//! Two engines load the same model: one exact, one with the skip at each requested rank. Both prefill the first
//! `prefix` tokens of a text file (prompt steps are never changed), then feed the next `forced` tokens one at a time
//! (teacher forcing). Per forced step the tool compares the distributions: mean and p99 KL (nats) and top-1
//! agreement, plus the share of routed entries dropped.
//!
//! Usage: `cargo run --release -p nexus-runtime --example bsl13_route_fidelity -- <moe model> <text> [prefix]
//! [forced] [ranks, comma-separated, 0 = bare "on"]`
//!
//! Security: read-only use of a local model and text the caller names; the text is capped at 256 KiB; lengths and
//! ranks are clamped/validated (CWE-400, CWE-20). Writes only to stdout. Attribution: rule from Basalt (MIT).
use nexus_runtime::route_tail::{Residency, RouteTailConfig, MAX_RANK};
use nexus_runtime::NexusEngine;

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

fn run(engine: &NexusEngine, ids: &[u32], prefix: usize, forced: usize) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().expect("state");
    engine
        .forward_chain(&ids[..prefix], 0, &mut st, false)
        .expect("prefill");
    ids[prefix..prefix + forced]
        .iter()
        .enumerate()
        .map(|(i, &t)| engine.forward_token(t, prefix + i, &mut st).expect("token"))
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (model, text) = match (args.get(1), args.get(2)) {
        (Some(m), Some(t)) => (m, t),
        _ => panic!("usage: bsl13_route_fidelity <model> <text> [prefix] [forced] [ranks]"),
    };
    let prefix: usize = args
        .get(3)
        .and_then(|v| v.parse().ok())
        .unwrap_or(256)
        .clamp(8, 8192);
    let forced: usize = args
        .get(4)
        .and_then(|v| v.parse().ok())
        .unwrap_or(64)
        .clamp(1, 2048);
    let ranks: Vec<usize> = args
        .get(5)
        .map(|s| {
            s.split(',')
                .filter_map(|v| v.trim().parse().ok())
                .filter(|&r| r <= MAX_RANK)
                .collect()
        })
        .unwrap_or_else(|| vec![0]);
    let raw = std::fs::read(text).expect("text");
    // SECURITY: bounded input; invalid UTF-8 replaced.
    let raw = String::from_utf8_lossy(&raw[..raw.len().min(256 * 1024)]).into_owned();
    let path = std::path::Path::new(model);
    let ctx = Some((prefix + forced + 8) as u64);
    let base_engine = NexusEngine::load(path, ctx).expect("load");
    base_engine.set_route_tail(None);
    let ids = base_engine.prompt_token_ids(&raw).expect("ids");
    assert!(
        ids.len() >= prefix + forced,
        "text has {} tokens, need {}",
        ids.len(),
        prefix + forced
    );
    let base = run(&base_engine, &ids, prefix, forced);
    drop(base_engine);
    println!("rank  dropped/entries  mean_kl     p99_kl      top1");
    for r in ranks {
        let engine = NexusEngine::load(path, ctx).expect("load");
        let cfg = RouteTailConfig {
            rank: (r > 0).then_some(r),
            residency: Residency::None,
        };
        engine.set_route_tail(Some(cfg));
        let got = run(&engine, &ids, prefix, forced);
        let s = engine.route_tail_stats().expect("stats");
        let mut kls = Vec::with_capacity(forced);
        let mut agree = 0usize;
        for (b, g) in base.iter().zip(&got) {
            let (p, q) = (softmax(b), softmax(g));
            let kl: f64 = p
                .iter()
                .zip(&q)
                .filter(|(a, _)| **a > 0.0)
                .map(|(a, c)| a * (a / c.max(1e-300)).ln())
                .sum();
            kls.push(kl.max(0.0));
            agree += usize::from(argmax(b) == argmax(g));
        }
        let mean = kls.iter().sum::<f64>() / kls.len() as f64;
        kls.sort_by(|a, b| a.total_cmp(b));
        let p99 = kls[(kls.len() * 99 / 100).min(kls.len() - 1)];
        let name = if r == 0 {
            "on".to_string()
        } else {
            r.to_string()
        };
        println!(
            "{name:<5} {:<16} {mean:<11.6} {p99:<11.6} {:.3}",
            format!("{}/{}", s.dropped, s.entries),
            agree as f64 / forced as f64
        );
    }
}
