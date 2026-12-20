// =============================================================================
// File: crates/nexus-runtime/tests/mpx_linger_real.rs
// Purpose: Real-model check of MPX-10 (hot session / linger). With NEXUS_REAL_LINGER_MODEL (a local GGUF path of a
//          chat model, e.g. Qwen 2.5 0.5B Instruct) a first chat turn over a ~600-token text lingers; the second
//          turn (first turn + answer + a new question) resumes it. The test checks that most of the second prompt
//          is taken from the lingering KV, that the answer equals the same request prefilled from scratch, and
//          reports time to first token both ways. Skips when the variable is unset. `MPX-LINGER` lines on stderr.
// Inputs / trust: an operator-supplied local model path; fixed prompt; no network.
// Outputs: test verdict and `MPX-LINGER` lines (archived by the HistoryTest recorder).
// Security controls exercised: capability-scoped reuse (CWE-639); bounded idle time (CWE-400).
// Dependencies: nexus_runtime.
// =============================================================================

use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};

fn msg(role: &str, content: &str) -> ChatMessageInput {
    ChatMessageInput {
        role: role.into(),
        content: content.into(),
    }
}

#[test]
fn second_turn_resumes_the_first_on_a_real_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_LINGER_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_LINGER_MODEL not set");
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
    let params = GenParams {
        max_tokens: 48,
        temperature: 0.0,
        ..GenParams::default()
    };
    let first = vec![msg(
        "user",
        &format!("{doc}\n\nWhich station logged the most rain? Answer in one sentence."),
    )];
    let inj = e.new_injector();
    inj.set_linger_secs(120).unwrap();
    let r1 = e
        .generate_chat_injectable(&first, &params, &inj, |_, _| true)
        .unwrap();
    let (id, kept) = inj.linger_report().expect("linger id");
    eprintln!("MPX-LINGER model={path}");
    eprintln!(
        "MPX-LINGER turn1 prompt={} kept={kept} ttft_ms={:.0} answer={:?}",
        r1.prompt_tokens, r1.ttft_ms, r1.text
    );

    let second = vec![
        first[0].clone(),
        msg("assistant", &r1.text),
        msg(
            "user",
            "And which station was the warmest? Answer in one sentence.",
        ),
    ];
    let n2 = e.chat_prompt_token_ids(&second).unwrap().len();
    // Fresh first, so the resumed run cannot benefit from a warmer cache.
    let fresh = e.generate_chat(&second, &params, |_, _| true).unwrap();
    let inj2 = e.new_injector();
    inj2.set_resume(&id).unwrap();
    let r2 = e
        .generate_chat_injectable(&second, &params, &inj2, |_, _| true)
        .unwrap();
    let reused = inj2.resumed_tokens();
    eprintln!(
        "MPX-LINGER turn2 prompt={n2} reused={reused} ttft_ms resumed={:.0} fresh={:.0}",
        r2.ttft_ms, fresh.ttft_ms
    );
    eprintln!("MPX-LINGER turn2 answer={:?}", r2.text);
    assert_eq!(
        r2.token_ids, fresh.token_ids,
        "resumed answer differs from the fresh one"
    );
    assert!(
        reused >= r1.prompt_tokens,
        "the first turn was prefilled again (reused {reused})"
    );
}
