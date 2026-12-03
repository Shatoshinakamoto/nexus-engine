// =============================================================================
// File: crates/nexus-runtime/tests/mpx_real.rs
// Purpose: MPX-1 and MPX-3 of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md on real models. For every model named in
//          NEXUS_REAL_INJECT_MODELS (comma-separated GGUF / `.nexus` / `.nxm` paths, loaded natively):
//   - follow-up: the model answers "Reply with only the word HELLO."; a follow-up queued before the answer ends
//     ("Now reply with only the word BANANA.") is attached when it ends on its stop token, in the same stream, and
//     the continuation equals a session whose prompt already held both turns (token for token, greedy);
//   - context update: the model lists numbers with a small budget; a context update with a fresh budget is
//     injected mid-list, and the test records whether the model continued (instead of starting over) and that the
//     answer ran past the original budget.
//          Skips when the variable is unset.
// Inputs / trust: operator-supplied local model paths; fixed prompt texts; no network.
// Outputs: `MPX-REAL` lines on stderr (texts before and after, verdicts), archived by the HistoryTest recorder.
// Security controls exercised: the context frame is fixed server text and the content is encoded as text
//   (CWE-74); the follow-up is attached only after a stop-token end (CWE-754).
// Dependencies: nexus_runtime.
// =============================================================================

use nexus_runtime::inject_routes::context_update_text;
use nexus_runtime::serving::{InjectBudget, InjectKind, InjectWhen};
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine, SpecOptions};

fn user(c: &str) -> Vec<ChatMessageInput> {
    vec![ChatMessageInput {
        role: "user".into(),
        content: c.into(),
    }]
}

fn greedy(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        ..GenParams::default()
    }
}

/// Follow-up after the answer. Returns (attached, first answer, follow-up answer).
fn follow_up(engine: &NexusEngine, path: &str) -> (bool, String, String) {
    let tok = engine.tokenizer();
    let inj = tok
        .chat_turn_injection("Now reply with only the word BANANA.")
        .expect("user-turn markers");
    let msgs = user("Reply with only the word HELLO.");
    let injector = engine.new_injector();
    injector
        .inject_with(
            &inj,
            Vec::new(),
            InjectWhen::AfterAnswer,
            InjectBudget::default(),
        )
        .unwrap();
    let mut ids = Vec::new();
    let r = engine
        .generate_chat_injectable(&msgs, &greedy(48), &injector, |t, _| {
            ids.push(t);
            true
        })
        .unwrap();
    let at = injector.follow_ups_applied_at();
    if at.len() != 1 {
        eprintln!(
            "MPX-REAL model={path} follow_up=not-attached finish={} text={:?}",
            r.finish_reason, r.text
        );
        return (false, r.text, String::new());
    }
    let n = at[0];
    let first = tok.decode(&ids[..n], true);
    let second = tok.decode(&ids[n..], true);
    // Exactness: the same context as one prompt continues with the same tokens.
    let mut long = engine.chat_prompt_token_ids(&msgs).unwrap();
    long.extend_from_slice(&ids[..n]);
    long.extend_from_slice(&inj);
    let mut b = engine
        .begin_session(long, &greedy(48), SpecOptions::off())
        .unwrap();
    while b.needs_prefill() {
        b.prefill(64).unwrap();
    }
    let mut want = Vec::new();
    while !b.is_done() {
        b.step(&mut |t: u32, _: &str| {
            want.push(t);
            true
        })
        .unwrap();
    }
    assert_eq!(
        &ids[n..],
        &want[..],
        "{path}: follow-up differs from the two-turn prompt"
    );
    (true, first, second)
}

/// Context update mid-answer with a fresh budget. Returns (ran longer, before, after).
fn context_update(engine: &NexusEngine, update: &str) -> (bool, String, String, usize) {
    let tok = engine.tokenizer();
    let frame = context_update_text(update);
    let inj = tok.chat_turn_injection(&frame).expect("user-turn markers");
    let msgs = user("Write the numbers from 1 to 12, separated by commas.");
    let budget = 14;
    let injector = engine.new_injector();
    let mut before = String::new();
    let mut after = String::new();
    let mut seen = 0usize;
    let r = engine
        .generate_chat_injectable(&msgs, &greedy(budget), &injector, |_, p| {
            seen += 1;
            if injector.applied_at().is_empty() {
                before.push_str(p);
            } else {
                after.push_str(p);
            }
            if seen == 8 {
                injector
                    .inject_kind(
                        &inj,
                        Vec::new(),
                        InjectKind::ContextTurn,
                        InjectWhen::Now,
                        InjectBudget {
                            extend_tokens: 0,
                            fresh: true,
                        },
                    )
                    .unwrap();
            }
            true
        })
        .unwrap();
    // Pieces emitted in the tick the injection entered can land in `before`; the token count is exact.
    (
        r.generated_tokens > budget || r.finish_reason == "stop",
        before,
        after,
        r.generated_tokens,
    )
}

/// MPX-6: boundary-aligned injection on a real model. Queued after token 2 during a multi-sentence answer, it waits
/// for the first sentence or line end (at most `MAX_BOUNDARY_WAIT_TOKENS` = 32 tokens) instead of cutting mid-word,
/// and the continuation matches the concatenated prompt token for token.
fn boundary_inject(engine: &NexusEngine, path: &str) -> (bool, usize, String, String) {
    let tok = engine.tokenizer();
    let inj = tok
        .chat_turn_injection("Stop and reply with only the word MANGO.")
        .expect("user-turn markers");
    let msgs = user("Write two short sentences about the ocean.");
    let injector = engine.new_injector();
    let mut ids = Vec::new();
    let mut seen = 0usize;
    let _r = engine
        .generate_chat_injectable(&msgs, &greedy(96), &injector, |t, _| {
            seen += 1;
            ids.push(t);
            if seen == 2 {
                injector
                    .inject_kind(
                        &inj,
                        Vec::new(),
                        InjectKind::Turn,
                        InjectWhen::Boundary,
                        InjectBudget::default(),
                    )
                    .unwrap();
            }
            true
        })
        .unwrap();
    let at = injector.applied_at();
    if at.len() != 1 {
        return (false, 0, tok.decode(&ids, true), String::new());
    }
    let n = at[0];
    let waited = n.saturating_sub(2);
    let before = tok.decode(&ids[..n], true);
    let waited_text = tok.decode(&ids[2..n], true);
    let after = tok.decode(&ids[n..], true);
    // Exactness: the same context as one prompt continues with the exact same greedy tokens.
    let mut long = engine.chat_prompt_token_ids(&msgs).unwrap();
    long.extend_from_slice(&ids[..n]);
    long.extend_from_slice(&inj);
    let mut b = engine
        .begin_session(long, &greedy(96 - n), SpecOptions::off())
        .unwrap();
    while b.needs_prefill() {
        b.prefill(64).unwrap();
    }
    let mut want = Vec::new();
    while !b.is_done() {
        b.step(&mut |t: u32, _: &str| {
            want.push(t);
            true
        })
        .unwrap();
    }
    assert_eq!(
        &ids[n..],
        &want[..],
        "{path}: boundary continuation differs from single prompt"
    );
    let ok = n > 2
        && waited <= nexus_runtime::MAX_BOUNDARY_WAIT_TOKENS
        && (waited == nexus_runtime::MAX_BOUNDARY_WAIT_TOKENS
            || nexus_runtime::is_boundary_ready(&waited_text, 0));
    (ok, waited, before, after)
}

#[test]
fn follow_ups_and_context_updates_on_real_models() {
    let Ok(list) = std::env::var("NEXUS_REAL_INJECT_MODELS") else {
        eprintln!("SKIP: NEXUS_REAL_INJECT_MODELS not set");
        return;
    };
    let mut failed = Vec::new();
    for path in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let engine = NexusEngine::load_universal(path, None).expect("load model");
        let name = std::path::Path::new(path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let (attached, first, second) = follow_up(&engine, path);
        let banana = second.to_ascii_uppercase().contains("BANANA");
        eprintln!("MPX-REAL model={name} follow_up attached={attached} banana={banana} first={first:?} second={second:?}");
        let (b_ok, b_waited, b_before, b_after) = boundary_inject(&engine, path);
        let mango = b_after.to_ascii_uppercase().contains("MANGO");
        eprintln!("MPX-REAL model={name} boundary ok={b_ok} waited={b_waited} mango={mango} before={b_before:?} after={b_after:?}");
        let mut longer = true;
        for update in [
            "After the number 12, also write the word END.",
            "Use semicolons instead of commas from now on.",
        ] {
            let (l, before, after, n) = context_update(&engine, update);
            longer &= l;
            let restarted =
                after.trim_start().starts_with("1,") || after.trim_start().starts_with("1;");
            eprintln!(
                "MPX-REAL model={name} context update={update:?} ran_longer={l} tokens={n} restarted={restarted} before={before:?} after={after:?}"
            );
        }
        if !attached || !banana || !longer || !b_ok || !mango {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "models that did not pass: {failed:?}");
}
