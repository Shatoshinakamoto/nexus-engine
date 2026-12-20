//! BSL-4 study tool (Basalt plan, wave 5): what a speculative verify window costs on a model, compared with one plain
//! decode step. Prints median milliseconds of: one `forward_token`; a `forward_chain` of 2..=4 tokens (all logits),
//! without and with the recurrent-state trail armed (the snapshots that let Qwen3.5 undo a rejected draft).
//!
//! Usage: `cargo run --release -p nexus-runtime --example bsl4_verify_cost -- <model.gguf|.nexus> [reps]`
//!
//! Security: read-only use of a local model file the caller names; fixed token ids inside the vocabulary; bounded
//! repetitions (at most 50) and positions (CWE-400). Writes nothing.
use nexus_runtime::NexusEngine;
use std::time::Instant;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: bsl4_verify_cost <model> [reps]");
    let reps: usize = args
        .get(2)
        .and_then(|r| r.parse().ok())
        .unwrap_or(7)
        .clamp(1, 50);
    let engine = NexusEngine::load(std::path::Path::new(path), Some(2048)).expect("load");
    let prompt = engine
        .prompt_token_ids("def fibonacci(n):\n    \"\"\"Return the n-th Fibonacci number.\"\"\"\n")
        .expect("ids");
    let mut base = engine.new_state().expect("state");
    engine
        .forward_chain(&prompt, 0, &mut base, false)
        .expect("prefill");
    let p = prompt.len();
    let tok = prompt[1];
    let mut one = Vec::new();
    for _ in 0..reps {
        let mut st = base.clone();
        let t = Instant::now();
        engine.forward_token(tok, p, &mut st).expect("token");
        one.push(t.elapsed().as_secs_f64() * 1e3);
    }
    println!("forward_token: {:.1} ms", median(one));
    for w in 2..=4usize {
        let toks: Vec<u32> = prompt[1..1 + w].to_vec();
        for trail in [false, true] {
            let mut v = Vec::new();
            for _ in 0..reps {
                let mut st = base.clone();
                if trail {
                    st.arm_ssm_trail(p, p + w - 1);
                }
                let t = Instant::now();
                engine
                    .forward_chain(&toks, p, &mut st, true)
                    .expect("chain");
                v.push(t.elapsed().as_secs_f64() * 1e3);
            }
            println!("forward_chain width {w} trail {trail}: {:.1} ms", median(v));
        }
        let mut v = Vec::new();
        for _ in 0..reps {
            let mut st = base.clone();
            let t = Instant::now();
            engine
                .forward_chain(&toks, p, &mut st, false)
                .expect("chain");
            v.push(t.elapsed().as_secs_f64() * 1e3);
        }
        println!(
            "forward_chain width {w} last logits only: {:.1} ms",
            median(v)
        );
    }
}
