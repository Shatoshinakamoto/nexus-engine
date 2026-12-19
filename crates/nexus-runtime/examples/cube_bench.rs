// =============================================================================
// File: crates/nexus-runtime/examples/cube_bench.rs
// Purpose: Rubik's Cube runtime benchmark (RCR-2 / RCR-14): measures greedy decode throughput of N concurrent
//          sessions on one loaded `.nexus` model in three execution forms, and checks that they produce the same
//          tokens:
//            serial   - each session alone, one whole forward pass per token (no sharing of weight reads);
//            whole    - all sessions in one batched pass per token (today's continuous batching);
//            pipeline - the model cut into S layer slices, one worker thread per slice, sessions split into S
//                       groups whose tiles circulate through the slices (the cube's depth ring with stage-parallel
//                       workers, RCR-2 + RCR-10).
// Usage:   cargo run --release -p nexus-runtime --example cube_bench -- MODEL.nexus MODE SESSIONS TOKENS [SLICES]
//          Set NEXUS_MATVEC_THREADS to control row-sharding threads inside one matvec (pipeline uses 1 per stage).
// Inputs / trust: a local model path and small integers from the command line (validated); no network.
// Output: one JSON line with mode, sessions, tokens, seconds, tokens/s and a SHA-256 of all generated ids; with
//         NEXUS_BENCH_METRICS=<new file> also the standard metrics file (BENCH-4, nexus_ollama::bench_metrics).
// Security: bounded arguments (CWE-20, CWE-400); the model is verified at load like any other.
// Dependencies: nexus-runtime, sha2, hex (workspace crates).
// =============================================================================

use nexus_runtime::{plan_layer_slices, BatchToken, CubeTile, InferenceState, NexusEngine};
use sha2::{Digest, Sha256};
use std::sync::mpsc::{channel, Sender};
use std::time::Instant;

/// Greedy choice (ties go to the lowest id, the same in every mode).
fn argmax(v: &[f32]) -> u32 {
    let mut best = 0usize;
    for (i, x) in v.iter().enumerate() {
        if *x > v[best] {
            best = i;
        }
    }
    best as u32
}

/// Distinct fixed prompts so sessions do not decode identical text.
fn prompt(k: usize) -> Vec<u32> {
    (0..8)
        .map(|i| (100 + 37 * k as u32 + 11 * i as u32) % 5000 + 10)
        .collect()
}

/// Prefills one session (untimed) and returns (state, next token, next position).
fn prefill(engine: &NexusEngine, k: usize) -> (InferenceState, u32, usize) {
    let mut st = engine.new_state().expect("state");
    let p = prompt(k);
    let logits = engine
        .forward_chain(&p, 0, &mut st, false)
        .expect("prefill");
    (st, argmax(logits.last().expect("logits")), p.len())
}

struct Group {
    ids: Vec<usize>,
    states: Vec<InferenceState>,
    next: Vec<u32>,
    pos: Vec<usize>,
    out: Vec<Vec<u32>>,
}

enum Msg {
    Work(Group, CubeTile),
    Stop,
}

/// Starts a decode tile for every session of a group (one token each).
fn begin_mut(engine: &NexusEngine, g: &mut Group) -> CubeTile {
    let items: Vec<BatchToken> = (0..g.ids.len())
        .map(|i| BatchToken {
            state: i,
            token: g.next[i],
            pos: g.pos[i],
            want_logits: true,
        })
        .collect();
    let refs: Vec<&mut InferenceState> = g.states.iter_mut().collect();
    engine.cube_begin(&refs, &items).expect("cube_begin")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: cube_bench MODEL.nexus serial|whole|pipeline SESSIONS TOKENS [SLICES]");
        std::process::exit(2);
    }
    let mode = args[2].as_str();
    // SECURITY: bounded numeric arguments (CWE-20, CWE-400).
    let n: usize = args[3]
        .parse()
        .ok()
        .filter(|v| (1..=64).contains(v))
        .expect("SESSIONS 1..=64");
    let t: usize = args[4]
        .parse()
        .ok()
        .filter(|v| (1..=512).contains(v))
        .expect("TOKENS 1..=512");
    let slices: usize = args.get(5).and_then(|v| v.parse().ok()).unwrap_or(4);
    let engine = NexusEngine::load(&args[1], None).expect("load model");
    let mut groups_out: Vec<Vec<u32>> = vec![Vec::new(); n];

    // Prefill every session first (not timed; the same in every mode).
    let mut pre: Vec<(InferenceState, u32, usize)> = (0..n).map(|k| prefill(&engine, k)).collect();
    let started = Instant::now();
    match mode {
        "serial" => {
            for (k, (st, next, pos)) in pre.iter_mut().enumerate() {
                for _ in 0..t {
                    groups_out[k].push(*next);
                    let l = engine.forward_token(*next, *pos, st).expect("forward");
                    *pos += 1;
                    *next = argmax(&l);
                }
            }
        }
        "whole" => {
            for _ in 0..t {
                let items: Vec<BatchToken> = pre
                    .iter()
                    .enumerate()
                    .map(|(k, (_, next, pos))| BatchToken {
                        state: k,
                        token: *next,
                        pos: *pos,
                        want_logits: true,
                    })
                    .collect();
                for (k, (_, next, _)) in pre.iter().enumerate() {
                    groups_out[k].push(*next);
                }
                let mut refs: Vec<&mut InferenceState> =
                    pre.iter_mut().map(|(s, _, _)| s).collect();
                let logits = engine.forward_batch(&mut refs, &items).expect("batch");
                for ((_, next, pos), l) in pre.iter_mut().zip(logits) {
                    *pos += 1;
                    *next = argmax(&l.expect("logits"));
                }
            }
        }
        "pipeline" => {
            let plan = plan_layer_slices(&engine, slices).expect("slice plan");
            let s = plan.len();
            let groups = s.min(n);
            let mut gs: Vec<Group> = (0..groups)
                .map(|_| Group {
                    ids: vec![],
                    states: vec![],
                    next: vec![],
                    pos: vec![],
                    out: vec![],
                })
                .collect();
            for (k, (st, next, pos)) in pre.drain(..).enumerate() {
                let g = &mut gs[k % groups];
                g.ids.push(k);
                g.states.push(st);
                g.next.push(next);
                g.pos.push(pos);
                g.out.push(Vec::new());
            }
            let engine_ref = &engine;
            let plan_ref = &plan;
            std::thread::scope(|scope| {
                let mut senders: Vec<Sender<Msg>> = Vec::with_capacity(s);
                let mut receivers = Vec::with_capacity(s);
                for _ in 0..s {
                    let (tx, rx) = channel::<Msg>();
                    senders.push(tx);
                    receivers.push(rx);
                }
                let (done_tx, done_rx) = channel::<Group>();
                for (stage, rx) in receivers.into_iter().enumerate() {
                    let to_next = senders[(stage + 1) % s].clone();
                    let done = done_tx.clone();
                    scope.spawn(move || {
                        while let Ok(msg) = rx.recv() {
                            let Msg::Work(mut g, mut tile) = msg else {
                                if stage + 1 < s {
                                    let _ = to_next.send(Msg::Stop);
                                }
                                return;
                            };
                            let mut refs: Vec<&mut InferenceState> = g.states.iter_mut().collect();
                            engine_ref
                                .cube_advance(&mut refs, &mut tile, &plan_ref[stage])
                                .expect("advance");
                            if stage + 1 < s {
                                drop(refs);
                                to_next.send(Msg::Work(g, tile)).expect("send");
                                continue;
                            }
                            let logits = engine_ref.cube_finish(&mut refs, tile).expect("finish");
                            drop(refs);
                            for (i, l) in logits.into_iter().enumerate() {
                                g.out[i].push(g.next[i]);
                                g.pos[i] += 1;
                                g.next[i] = argmax(&l.expect("logits"));
                            }
                            if g.out[0].len() == t {
                                done.send(g).expect("done");
                            } else {
                                let tile = begin_mut(engine_ref, &mut g);
                                to_next.send(Msg::Work(g, tile)).expect("send");
                            }
                        }
                    });
                }
                for mut g in gs.drain(..) {
                    let tile = begin_mut(engine_ref, &mut g);
                    senders[0].send(Msg::Work(g, tile)).expect("send");
                }
                for _ in 0..groups {
                    let g = done_rx.recv().expect("group done");
                    for (i, id) in g.ids.iter().enumerate() {
                        groups_out[*id] = g.out[i].clone();
                    }
                }
                senders[0].send(Msg::Stop).expect("stop");
            });
        }
        other => panic!("unknown mode {other}"),
    }
    let secs = started.elapsed().as_secs_f64();
    // BENCH-4: standard metrics rows for the benchmark archive (opt-in via NEXUS_BENCH_METRICS).
    let ctx = format!(
        "{mode}, {n} sessions x {t} tokens, {} slices",
        if mode == "pipeline" { slices } else { 1 }
    );
    let mut m = nexus_ollama::bench_metrics::BenchMetrics::new("cube_bench");
    m.push("tokens_out", (n * t) as f64, "tokens", &ctx);
    m.push("wall_s", secs, "s", &ctx);
    let tps = (n * t) as f64 / secs.max(1e-9);
    m.push("total_tokens_per_s", tps, "tok/s", &ctx);
    if let Err(e) = m.write_from_env() {
        eprintln!("cube_bench: metrics file not written: {e}");
    }
    let mut h = Sha256::new();
    for o in &groups_out {
        for tok in o {
            h.update(tok.to_le_bytes());
        }
    }
    println!(
        "{{\"mode\":\"{mode}\",\"sessions\":{n},\"tokens_per_session\":{t},\"slices\":{},\"matvec_threads\":{},\"seconds\":{secs:.3},\"tokens_per_second\":{:.2},\"ids_sha256\":\"{}\"}}",
        if mode == "pipeline" { slices } else { 1 },
        nexus_runtime::matvec_threads(),
        (n * t) as f64 / secs,
        hex::encode(h.finalize())
    );
}
