// =============================================================================
// File: crates/nexus-runtime/tests/mpx_rewind_branch_real.rs
// Purpose: Real-model check of MPX-11 (rewind/replace and A/B branch). With NEXUS_REAL_REWIND_MODEL (a local GGUF
//          path of a chat model, e.g. Qwen 2.5 0.5B Instruct):
//   - rewind: a chat over a ~600-token text is answered for a few tokens, then its question is edited; the session
//     keeps the KV of the shared text, restarts the answer, and the new answer equals the edited request prefilled
//     from scratch. The same through the serial injectable path (the client is told to roll back to 0);
//   - branch: a running answer is branched after a few tokens; the running answer is unchanged, and the branch
//     (context so far + a short addition, resumed from the shared KV) equals a separate run on that context.
//   Skips when the variable is unset. `MPX-REWIND` lines on stderr (archived by the HistoryTest recorder).
// Inputs / trust: an operator-supplied local model path; fixed prompts; no network.
// Security controls exercised: rewind stays inside the caller's own stream; branch ids are single-use capabilities
//                              (CWE-639); bounded sizes (CWE-400).
// Dependencies: nexus_runtime.
// =============================================================================

use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine, SpecOptions};
use std::time::Instant;

fn msg(role: &str, content: &str) -> ChatMessageInput {
    ChatMessageInput {
        role: role.into(),
        content: content.into(),
    }
}

fn greedy(n: usize) -> GenParams {
    GenParams {
        max_tokens: n,
        temperature: 0.0,
        ..GenParams::default()
    }
}

/// Prefills what is left, then steps until `got` holds `k` tokens or the session ends.
fn run_to(s: &mut nexus_runtime::GenSession<'_>, got: &mut Vec<u32>, k: usize) {
    while s.needs_prefill() {
        s.prefill(256).unwrap();
    }
    while got.len() < k && !s.is_done() {
        s.step(&mut |t: u32, _: &str| {
            got.push(t);
            true
        })
        .unwrap();
    }
}

fn fresh(e: &NexusEngine, prompt: &[u32], n: usize) -> Vec<u32> {
    let mut s = e
        .begin_session(prompt.to_vec(), &greedy(n), SpecOptions::off())
        .unwrap();
    let mut got = Vec::new();
    run_to(&mut s, &mut got, usize::MAX);
    got
}

#[test]
fn rewind_and_branch_on_a_real_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_REWIND_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_REWIND_MODEL not set");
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
    let ask = |q: &str| {
        e.chat_prompt_token_ids(&[msg("user", &format!("{doc}\n\n{q}"))])
            .unwrap()
    };
    let a = ask("Which station logged the most rain? Answer in one sentence.");
    let b = ask("Which station was the warmest? Answer in one sentence.");
    let n = 40;
    eprintln!(
        "MPX-REWIND model={path} prompt_a={} prompt_b={}",
        a.len(),
        b.len()
    );

    // Session API: rewind after 6 tokens keeps the shared text.
    let want_b = fresh(&e, &b, n);
    let mut s = e
        .begin_session(a.clone(), &greedy(n), SpecOptions::off())
        .unwrap();
    let mut got = Vec::new();
    run_to(&mut s, &mut got, 6);
    let t = Instant::now();
    let kept = s.rewind(b.clone()).unwrap();
    let mut after = Vec::new();
    run_to(&mut s, &mut after, 1);
    let first_ms = t.elapsed().as_secs_f64() * 1000.0;
    run_to(&mut s, &mut after, usize::MAX);
    let t = Instant::now();
    let mut s2 = e
        .begin_session(b.clone(), &greedy(n), SpecOptions::off())
        .unwrap();
    let mut one = Vec::new();
    run_to(&mut s2, &mut one, 1);
    let fresh_ms = t.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "MPX-REWIND session kept={kept}/{} first_token_ms rewound={first_ms:.0} fresh={fresh_ms:.0}",
        b.len()
    );
    eprintln!(
        "MPX-REWIND session answer={:?}",
        e.tokenizer().decode(&after, true)
    );
    assert_eq!(after, want_b, "rewound answer differs from a fresh run");
    assert!(
        kept * 2 > b.len(),
        "most of the shared text should be kept (kept {kept})"
    );

    // Serial injectable path: the stream is rewound after 5 tokens; the client drops what it had.
    let inj = e.new_injector();
    let mut client: Vec<u32> = Vec::new();
    let mut stage = 0;
    let r = e
        .generate_ids_injectable(a.clone(), &greedy(n), &inj, |tok, _| {
            if stage == 1 && inj.undone_at().contains(&0) {
                client.clear();
                stage = 2;
            }
            client.push(tok);
            if client.len() == 5 && stage == 0 {
                inj.rewind(&b).unwrap();
                stage = 1;
            }
            true
        })
        .unwrap();
    assert_eq!(inj.rewinds(), 1);
    assert_eq!(
        r.token_ids, want_b,
        "rewound stream differs from a fresh run"
    );
    assert_eq!(client, want_b, "client view after the roll-back");

    // Branch: the running answer is unchanged; the branch equals a separate run on its context.
    let plain = fresh(&e, &a, n);
    let inj = e.new_injector();
    let mut k = 0;
    let mut rx = None;
    let r = e
        .generate_ids_injectable(a.clone(), &greedy(n), &inj, |_, _| {
            k += 1;
            if k == 5 {
                rx = Some(inj.request_branch().unwrap());
            }
            true
        })
        .unwrap();
    assert_eq!(r.token_ids, plain, "the branch changed the running answer");
    let point = rx.unwrap().recv().unwrap().expect("dense model branches");
    let mut ids = point.tokens.clone();
    ids.extend(e.prompt_token_ids(" In short, station").unwrap());
    let inj2 = e.new_injector();
    inj2.set_resume(&point.id).unwrap();
    let br = e
        .generate_ids_injectable(ids.clone(), &point.params, &inj2, |_, _| true)
        .unwrap();
    eprintln!(
        "MPX-REWIND branch from={} reused={} answer={:?}",
        point.tokens.len(),
        inj2.resumed_tokens(),
        br.text
    );
    assert_eq!(
        br.token_ids,
        fresh(&e, &ids, n),
        "branch differs from a separate run"
    );
    assert_eq!(
        inj2.resumed_tokens(),
        point.tokens.len(),
        "the branch reuses the shared KV"
    );
}
