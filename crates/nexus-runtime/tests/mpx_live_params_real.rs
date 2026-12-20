// =============================================================================
// File: crates/nexus-runtime/tests/mpx_live_params_real.rs
// Purpose: Real-model check of MPX-9 (live parameter update). With NEXUS_REAL_PARAMS_MODEL (a local GGUF path of a
//          chat model, e.g. Qwen 2.5 0.5B Instruct) the model is asked for a numbered list of ten fruits (greedy).
//          While it writes, three updates are sent from the stream callback, one per run:
//   - stop: the stop string "\n6." is added, so the list ends after five items; the text is the start of the
//     unchanged answer;
//   - warm: temperature 0.8 / top-p 0.95; the answer equals a session that switched at the reported step;
//   - ban: a -100 logit bias on the token the model was about to write; it never appears after the switch, and the
//     answer equals the session reference.
//          Skips when the variable is unset. `MPX-PARAMS` lines on stderr carry the texts.
// Inputs / trust: an operator-supplied local model path; fixed prompt; no network.
// Outputs: test verdict and `MPX-PARAMS` lines (archived by the HistoryTest recorder).
// Security controls exercised: live values validated like a request (CWE-20); bias ids range-checked (CWE-129).
// Dependencies: nexus_runtime.
// =============================================================================

use nexus_runtime::serving::InjectWhen;
use nexus_runtime::{ChatMessageInput, GenParams, LiveParams, NexusEngine, SpecOptions};

const SWITCH_AFTER: usize = 8;

fn params() -> GenParams {
    GenParams {
        max_tokens: 120,
        temperature: 0.0,
        ..GenParams::default()
    }
}

/// Session-API reference: the chat prompt, switched to `update` after exactly `k` tokens; returns (ids, text).
fn reference(
    e: &NexusEngine,
    prompt: &[u32],
    k: usize,
    update: Option<&LiveParams>,
) -> (Vec<u32>, String) {
    let mut s = e
        .begin_session(prompt.to_vec(), &params(), SpecOptions::off())
        .unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let (mut ids, mut text) = (Vec::new(), String::new());
    while !s.is_done() {
        if ids.len() == k {
            if let Some(u) = update {
                s.set_live_params(u).unwrap();
            }
        }
        s.step(&mut |t: u32, p: &str| {
            ids.push(t);
            text.push_str(p);
            true
        })
        .unwrap();
    }
    (ids, text)
}

/// Streams the chat and sends `update` after `SWITCH_AFTER` received tokens; returns (ids, text, applied_at).
fn live(
    e: &NexusEngine,
    msgs: &[ChatMessageInput],
    update: &LiveParams,
) -> (Vec<u32>, String, Vec<usize>) {
    let inj = e.new_injector();
    let mut n = 0usize;
    let r = e
        .generate_chat_injectable(msgs, &params(), &inj, |_, _| {
            n += 1;
            if n == SWITCH_AFTER {
                inj.set_params(update.clone(), InjectWhen::Now).unwrap();
            }
            true
        })
        .unwrap();
    (r.token_ids, r.text, inj.applied_at())
}

#[test]
fn live_parameter_updates_on_a_real_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_PARAMS_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_PARAMS_MODEL not set");
        return;
    };
    let e = NexusEngine::load_universal(&path, None).expect("load model");
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: "List ten fruits as a numbered list, one per line, with no other text.".into(),
    }];
    let prompt = e.chat_prompt_token_ids(&msgs).unwrap();
    let (base_ids, base_text) = reference(&e, &prompt, usize::MAX, None);
    eprintln!("MPX-PARAMS model={path}");
    eprintln!("MPX-PARAMS base={base_text:?}");
    assert!(
        base_text.contains("\n6."),
        "the unchanged answer has no sixth item: {base_text:?}"
    );

    // stop: the list ends after five items.
    let stop = LiveParams {
        stop_sequences: Some(vec!["\n6.".into()]),
        ..LiveParams::default()
    };
    let (_, text, at) = live(&e, &msgs, &stop);
    eprintln!("MPX-PARAMS stop applied_at={at:?} text={text:?}");
    assert_eq!(at.len(), 1);
    assert!(
        base_text.starts_with(&text),
        "stopped text is not the start of the unchanged answer"
    );
    assert!(
        text.contains("\n5.") && !text.contains("\n6."),
        "list did not end after item 5: {text:?}"
    );

    // warm: equals the session switched at the same step.
    let warm = LiveParams {
        temperature: Some(0.8),
        top_p: Some(0.95),
        ..LiveParams::default()
    };
    let (ids, text, at) = live(&e, &msgs, &warm);
    eprintln!("MPX-PARAMS warm applied_at={at:?} text={text:?}");
    let (want, _) = reference(&e, &prompt, at[0], Some(&warm));
    assert_eq!(ids, want, "warm update differs from the session reference");
    assert_eq!(
        ids[..at[0]],
        base_ids[..at[0]],
        "tokens before the switch changed"
    );

    // ban: the token the model would write next never appears after the switch.
    let probe = live(
        &e,
        &msgs,
        &LiveParams {
            top_k: Some(40),
            ..LiveParams::default()
        },
    );
    let k = probe.2[0];
    let banned = base_ids[k];
    let ban = LiveParams {
        logit_bias: Some(vec![(banned, -100.0)]),
        ..LiveParams::default()
    };
    let (ids, text, at) = live(&e, &msgs, &ban);
    let piece = e.tokenizer().decode(&[banned], false);
    eprintln!("MPX-PARAMS ban token={banned} piece={piece:?} applied_at={at:?} text={text:?}");
    assert_eq!(at, vec![k]);
    assert!(
        !ids[k..].contains(&banned),
        "banned token written after the switch"
    );
    let (want, _) = reference(&e, &prompt, k, Some(&ban));
    assert_eq!(ids, want, "ban update differs from the session reference");
}
