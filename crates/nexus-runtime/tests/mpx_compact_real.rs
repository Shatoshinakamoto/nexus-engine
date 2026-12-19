// =============================================================================
// File: crates/nexus-runtime/tests/mpx_compact_real.rs
// Purpose: Real-model check of MPX-13 (context compaction). With NEXUS_REAL_COMPACT_MODEL (a local GGUF path of a
//          chat model, e.g. Qwen 2.5 0.5B Instruct) a chat over a ~650-token text is answered for a few tokens, then
//          compacted by hand (filling a 32k window on a CPU would take too long here): the first 24 tokens and the
//          last 160 are kept around the fixed marker. The test checks that the answer goes on, that it equals a
//          fresh session started on the compacted context, and prints the text before and after (`MPX-COMPACT`
//          lines on stderr). Skips when the variable is unset.
// Inputs / trust: an operator-supplied local model path; fixed prompt; no network.
// Security controls exercised: fixed server marker text (CWE-74); bounded sizes (CWE-20).
// Dependencies: nexus_runtime.
// =============================================================================

use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine, SpecOptions};

#[test]
fn compacted_answer_continues_on_a_real_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_COMPACT_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_COMPACT_MODEL not set");
        return;
    };
    let e = NexusEngine::load_universal(&path, None).expect("load model");
    let mut doc = String::new();
    for i in 1..=24 {
        doc.push_str(&format!(
            "Station {i} logged a temperature of {} degrees and {} millimetres of rain on day {i}. ",
            10 + (i * 7) % 13,
            (i * 5) % 9
        ));
    }
    let msgs = [ChatMessageInput {
        role: "user".into(),
        content: format!(
            "{doc}\n\nList the stations that logged more than 6 millimetres of rain, one per line."
        ),
    }];
    let prompt = e.chat_prompt_token_ids(&msgs).unwrap();
    let params = GenParams {
        max_tokens: 80,
        temperature: 0.0,
        ..GenParams::default()
    };
    let mut s = e
        .begin_session(prompt.clone(), &params, SpecOptions::off())
        .unwrap();
    s.set_compaction(24, 160).unwrap();
    let mut before = Vec::new();
    while s.needs_prefill() {
        s.prefill(256).unwrap();
    }
    while before.len() < 12 && !s.is_done() {
        s.step(&mut |t: u32, _: &str| {
            before.push(t);
            true
        })
        .unwrap();
    }
    let r = s.compact().unwrap();
    let compacted = s.prompt_ids().to_vec();
    eprintln!(
        "MPX-COMPACT model={path} prompt={} report={r:?} compacted_context={}",
        prompt.len(),
        compacted.len()
    );
    eprintln!(
        "MPX-COMPACT context={:?}",
        e.tokenizer().decode(&compacted, false)
    );
    let mut after = Vec::new();
    while s.needs_prefill() {
        s.prefill(256).unwrap();
    }
    while !s.is_done() {
        s.step(&mut |t: u32, _: &str| {
            after.push(t);
            true
        })
        .unwrap();
    }
    let res = s.finish(&mut |_, _| true);
    eprintln!(
        "MPX-COMPACT before={:?}",
        e.tokenizer().decode(&before, true)
    );
    eprintln!("MPX-COMPACT after={:?}", e.tokenizer().decode(&after, true));
    eprintln!(
        "MPX-COMPACT whole={:?} finish={}",
        res.text, res.finish_reason
    );
    assert_eq!(
        res.token_ids.len(),
        before.len() + after.len(),
        "the result holds the whole answer"
    );
    assert!(!after.is_empty(), "the answer did not go on");
    // Exact given the (lossy) compacted context.
    let left = params.max_tokens - before.len();
    let mut f = e
        .begin_session(
            compacted,
            &GenParams {
                max_tokens: left,
                ..params.clone()
            },
            SpecOptions::off(),
        )
        .unwrap();
    let mut fresh = Vec::new();
    while f.needs_prefill() {
        f.prefill(256).unwrap();
    }
    while !f.is_done() {
        f.step(&mut |t: u32, _: &str| {
            fresh.push(t);
            true
        })
        .unwrap();
    }
    assert_eq!(
        after, fresh,
        "continuation differs from a fresh run on the compacted context"
    );
}
