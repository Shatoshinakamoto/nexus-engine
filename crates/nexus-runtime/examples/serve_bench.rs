// =============================================================================
// File: crates/nexus-runtime/examples/serve_bench.rs
// Purpose: Rubik's Cube runtime benchmark of the SERVED path (RCR-14): N concurrent greedy requests through the
//          continuous-batching scheduler (one batched weight pass per tick), measuring what a user of the server
//          sees: total tokens/s, tokens/s per GB of model file, time to first token, inter-token latency (p50 / p95),
//          injection latency (inject call -> injection inside the context), undo latency (undo call -> rollback
//          done) and KV page use / fragmentation from the scheduler's telemetry. `cube_bench` covers the
//          slice-count axis (serial, whole pass, stage-parallel pipeline).
// Usage:   cargo run --release -p nexus-runtime --example serve_bench -- MODEL SESSIONS TOKENS [INJECT_AT]
//          INJECT_AT (default 8): every request injects 3 tokens after that many received tokens and undoes the
//          injection 4 tokens later; 0 turns injection off.
// Inputs / trust: a local model path and small integers from the command line (validated); no network.
// Output: one JSON line; with NEXUS_BENCH_METRICS=<new file> also the standard metrics file (BENCH-4,
//         nexus_ollama::bench_metrics).
// Security: bounded arguments (CWE-20, CWE-400); the model is verified at load like any other.
// Dependencies: nexus-runtime only.
// =============================================================================

use nexus_runtime::serving::BatchingConfig;
use nexus_runtime::{GenParams, NexusEngine};
use std::sync::Arc;
use std::time::Instant;

/// Distinct fixed prompts so sessions do not decode identical text.
fn prompt(k: usize, vocab: u32) -> Vec<u32> {
    (0..16)
        .map(|i| (100 + 37 * k as u32 + 11 * i as u32) % (vocab - 20) + 10)
        .collect()
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let i = ((v.len() - 1) as f64 * p).round() as usize;
    v[i]
}

#[derive(Default)]
struct One {
    ttft_ms: f64,
    itl_ms: Vec<f64>,
    tokens: usize,
    inject_ms: Option<f64>,
    undo_ms: Option<f64>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: serve_bench MODEL SESSIONS TOKENS [INJECT_AT]");
        std::process::exit(2);
    }
    // SECURITY: bounded inputs (CWE-20, CWE-400).
    let n: usize = args[2]
        .parse()
        .ok()
        .filter(|v| (1..=64).contains(v))
        .expect("SESSIONS 1..=64");
    let t: usize = args[3]
        .parse()
        .ok()
        .filter(|v| (1..=1024).contains(v))
        .expect("TOKENS 1..=1024");
    let inject_at: usize = args
        .get(4)
        .and_then(|v| v.parse().ok())
        .filter(|v| *v <= 512)
        .unwrap_or(8);
    let model_gb = std::fs::metadata(&args[1])
        .map(|m| m.len() as f64 / 1e9)
        .unwrap_or(0.0);
    let engine = Arc::new(NexusEngine::load(&args[1], None).expect("load model"));
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            max_running: n,
            ..BatchingConfig::default()
        })
        .expect("batching");
    let vocab = engine.manifest().architecture.vocab_size as u32;
    let params = GenParams {
        max_tokens: t,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    };
    let start = Instant::now();
    let workers: Vec<_> = (0..n)
        .map(|k| {
            let e = Arc::clone(&engine);
            let p = params.clone();
            std::thread::spawn(move || {
                let t0 = Instant::now();
                let req = e.submit_batched(prompt(k, vocab), &p).expect("submit");
                let inj = req.injector();
                let mut one = One::default();
                let mut last = t0;
                let mut received = 0usize;
                let mut inject_sent: Option<Instant> = None;
                let mut undo_sent: Option<Instant> = None;
                let r = req
                    .wait(|_, _| {
                        let now = Instant::now();
                        if received == 0 {
                            one.ttft_ms = now.duration_since(t0).as_secs_f64() * 1e3;
                        } else {
                            one.itl_ms
                                .push(now.duration_since(last).as_secs_f64() * 1e3);
                        }
                        last = now;
                        received += 1;
                        if let (Some(s), None) = (inject_sent, one.inject_ms) {
                            // The injection is applied at a step boundary before this token was produced.
                            if !inj.applied_at().is_empty() || !inj.undone_at().is_empty() {
                                one.inject_ms = Some(now.duration_since(s).as_secs_f64() * 1e3);
                            }
                        }
                        if let (Some(s), None) = (undo_sent, one.undo_ms) {
                            if !inj.undone_at().is_empty() {
                                one.undo_ms = Some(now.duration_since(s).as_secs_f64() * 1e3);
                            }
                        }
                        if inject_at > 0 && received == inject_at {
                            inj.inject(&[11, 12, 13]).expect("inject");
                            inject_sent = Some(Instant::now());
                        }
                        if inject_at > 0
                            && one.inject_ms.is_some()
                            && undo_sent.is_none()
                            && received >= inject_at + 4
                        {
                            let _ = inj.request_undo();
                            undo_sent = Some(Instant::now());
                        }
                        true
                    })
                    .expect("generate");
                one.tokens = r.generated_tokens;
                one
            })
        })
        .collect();
    let results: Vec<One> = workers
        .into_iter()
        .map(|w| w.join().expect("worker"))
        .collect();
    let secs = start.elapsed().as_secs_f64();
    // Tokens kept in the answers (rolled-back tokens are regenerated and not counted twice). A request may end
    // early at an end-of-text token; the count is what was really produced.
    let tokens: usize = results.iter().map(|r| r.tokens).sum();
    let mut ttft: Vec<f64> = results.iter().map(|r| r.ttft_ms).collect();
    let mut itl: Vec<f64> = results
        .iter()
        .flat_map(|r| r.itl_ms.iter().copied())
        .collect();
    let mut inj: Vec<f64> = results.iter().filter_map(|r| r.inject_ms).collect();
    let mut und: Vec<f64> = results.iter().filter_map(|r| r.undo_ms).collect();
    let st = engine.batching_stats().expect("stats");
    let tps = tokens as f64 / secs.max(1e-9);
    let snap = st.snapshot();
    // BENCH-4: standard metrics rows for the benchmark archive (opt-in via NEXUS_BENCH_METRICS).
    let ctx = format!("served, {n} sessions x {t} tokens, inject_at {inject_at}");
    let mut m = nexus_ollama::bench_metrics::BenchMetrics::new("serve_bench");
    m.push("tokens_out", tokens as f64, "tokens", &ctx);
    m.push("wall_s", secs, "s", &ctx);
    m.push("total_tokens_per_s", tps, "tok/s", &ctx);
    if model_gb > 0.0 {
        m.push("tokens_per_s_per_gb", tps / model_gb, "tok/s/GB", &ctx);
    }
    m.push("ttft_ms_p50", pct(&mut ttft, 0.5), "ms", &ctx);
    m.push("ttft_ms_p95", pct(&mut ttft, 0.95), "ms", &ctx);
    m.push("itl_ms_p50", pct(&mut itl, 0.5), "ms", &ctx);
    m.push("itl_ms_p95", pct(&mut itl, 0.95), "ms", &ctx);
    if !inj.is_empty() {
        m.push("inject_ms_p50", pct(&mut inj, 0.5), "ms", &ctx);
        m.push("undo_ms_p50", pct(&mut und, 0.5), "ms", &ctx);
    }
    if let Err(e) = m.write_from_env() {
        eprintln!("serve_bench: metrics file not written: {e}");
    }
    println!(
        "{}",
        serde_json::json!({
            "mode": "served",
            "sessions": n,
            "tokens_per_session": t,
            "inject_at": inject_at,
            "model_gb": (model_gb * 1000.0).round() / 1000.0,
            "seconds": (secs * 1000.0).round() / 1000.0,
            "tokens_per_second": (tps * 100.0).round() / 100.0,
            "tokens_per_second_per_gb": if model_gb > 0.0 { ((tps / model_gb) * 100.0).round() / 100.0 } else { 0.0 },
            "ttft_ms_p50": pct(&mut ttft, 0.5).round(),
            "ttft_ms_p95": pct(&mut ttft, 0.95).round(),
            "itl_ms_p50": (pct(&mut itl, 0.5) * 10.0).round() / 10.0,
            "itl_ms_p95": (pct(&mut itl, 0.95) * 10.0).round() / 10.0,
            "inject_ms_p50": (pct(&mut inj, 0.5) * 10.0).round() / 10.0,
            "inject_ms_p95": (pct(&mut inj, 0.95) * 10.0).round() / 10.0,
            "undo_ms_p50": (pct(&mut und, 0.5) * 10.0).round() / 10.0,
            "undo_ms_p95": (pct(&mut und, 0.95) * 10.0).round() / 10.0,
            "injections_measured": inj.len(),
            "undos_measured": und.len(),
            "kv_pages_peak": snap["kv_pages_peak"],
            "kv_pages_total": snap["kv_pages_total"],
            "kv_fragmentation_avg_permille": snap["kv_fragmentation_avg_permille"],
            "batching": snap,
        })
    );
}
