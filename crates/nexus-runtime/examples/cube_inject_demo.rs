// =============================================================================
// File: crates/nexus-runtime/examples/cube_inject_demo.rs
// Purpose: Real-model demonstration of RCR-4 (mid-prompt injection at a Safe Mutation Window): a chat session
//          starts answering, then a new user turn is injected while it is generating, and the session continues
//          with the new instruction without being restarted. A control run without the injection is printed too.
// Usage:   cargo run --release -p nexus-runtime --example cube_inject_demo -- MODEL.nexus [AFTER_TOKENS]
//          The new user turn uses the model's own turn markers (ChatML and Llama 3 templates are supported).
// Inputs / trust: a local model path and a small integer (validated); fixed prompt texts; no network.
// Output: JSON lines with the control text, the text before the injection and the text after it.
// Security: bounded arguments (CWE-20, CWE-400); injected text goes through the same tokenizer and caps as prompts.
// Dependencies: nexus-runtime, serde_json (workspace crates).
// =============================================================================

use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine, SpecOptions};

/// Greedy-generates up to `n` tokens and returns their text.
fn gen(s: &mut nexus_runtime::GenSession<'_>, n: usize) -> String {
    let mut text = String::new();
    for _ in 0..n {
        if s.is_done() {
            break;
        }
        let mut cb = |_: u32, piece: &str| {
            text.push_str(piece);
            true
        };
        s.step(&mut cb).expect("step");
    }
    text
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: cube_inject_demo MODEL.nexus [AFTER_TOKENS]");
        std::process::exit(2);
    }
    // SECURITY: bounded argument (CWE-20, CWE-400).
    let after: usize = args
        .get(2)
        .and_then(|v| v.parse().ok())
        .filter(|v| (1..=64).contains(v))
        .unwrap_or(10);
    let engine = NexusEngine::load(&args[1], None).expect("load model");
    let messages = vec![ChatMessageInput {
        role: "user".into(),
        content: "Count from 1 to 40, separated by commas.".into(),
    }];
    let prompt = engine
        .chat_prompt_token_ids(&messages)
        .expect("chat prompt");
    let params = GenParams {
        max_tokens: 60,
        temperature: 0.0,
        ..GenParams::default()
    };
    let injection = "Stop counting now. Reply with only the word DONE.";

    // Control: no injection.
    let mut c = engine
        .begin_session(prompt.clone(), &params, SpecOptions::off())
        .expect("session");
    while c.needs_prefill() {
        c.prefill(64).expect("prefill");
    }
    let control = gen(&mut c, after + 12);

    // Injected run.
    let mut s = engine
        .begin_session(prompt, &params, SpecOptions::off())
        .expect("session");
    while s.needs_prefill() {
        s.prefill(64).expect("prefill");
    }
    let before = gen(&mut s, 12);
    s.inject_user_turn(injection).expect("inject");
    let injected_tokens = s.pending_injection();
    let after_text = gen(&mut s, after);
    println!("{}", serde_json::json!({ "control": control }));
    println!(
        "{}",
        serde_json::json!({ "before_injection": before, "injected_tokens": injected_tokens, "after_injection": after_text })
    );
}
