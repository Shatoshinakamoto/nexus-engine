// =============================================================================
// File: crates/nexus-runtime/tests/mpx_linger.rs
// Purpose: Proves MPX-10 (hot session / linger, V11) of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md on a
//          deterministic synthetic model:
//   - a finished session kept with `linger` is resumed by a later session whose prompt continues the conversation:
//     the whole finished conversation is taken from the lingering KV (no re-prefill) and the answer equals a
//     session that prefilled everything;
//   - the same through the serial injectable path and the batching scheduler (tight KV budget, preemption): the
//     resumed request reports the reused tokens and answers exactly like a fresh request;
//   - an id resumes once; unknown ids reuse nothing and change nothing; malformed ids and idle times above the cap
//     are refused; a weight/gate change drops lingering sessions.
// Inputs/Outputs: synthetic GGUF compiled into a per-test scratch directory under CARGO_TARGET_TMPDIR (removed on
//                 drop). No network, no real weights.
// Security controls exercised: capability-scoped reuse (CWE-639), single use, bounded idle time (CWE-400),
//                              id allow-list (CWE-20), drop on weight change (CWE-664).
// Dependencies: `nexus_runtime`, `nexus_ollama` synthetic fixture builders.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::serving::BatchingConfig;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine, SpecOptions, MAX_LINGER_SECS};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("mpx10_{label}_{}_{id}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn engine(dir: &Path) -> NexusEngine {
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let out = dir.join("dense.nexus");
    compile_gguf(
        &src,
        &out,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    NexusEngine::load(&out, Some(512)).unwrap()
}

fn greedy(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

/// Runs `s` (prefilling what is left) to its end; returns the emitted tokens.
fn finish(s: &mut nexus_runtime::GenSession<'_>) -> Vec<u32> {
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut got = Vec::new();
    while !s.is_done() {
        s.step(&mut |t: u32, _: &str| {
            got.push(t);
            true
        })
        .unwrap();
    }
    got
}

fn fresh(e: &NexusEngine, prompt: &[u32], budget: usize) -> Vec<u32> {
    let mut s = e
        .begin_session(prompt.to_vec(), &greedy(budget), SpecOptions::off())
        .unwrap();
    finish(&mut s)
}

fn user(t: &str) -> ChatMessageInput {
    ChatMessageInput {
        role: "user".into(),
        content: t.into(),
    }
}

/// Session API: the next turn starts from the lingering KV of the whole finished conversation and answers exactly
/// like a session that prefilled everything.
#[test]
fn resumed_session_skips_the_conversation_and_equals_a_fresh_one() {
    let s = Scratch::new("session");
    let e = engine(&s.0);
    let mut checked = 0;
    for i in 0..40u32 {
        let prompt = e.prompt_token_ids(&format!("w{i} x{}", i % 5)).unwrap();
        let mut a = e
            .begin_session(prompt.clone(), &greedy(16), SpecOptions::off())
            .unwrap();
        let ans = finish(&mut a);
        if ans.len() < 2 {
            continue;
        }
        let (id, kept) = a
            .linger(Duration::from_secs(60))
            .expect("dense model lingers");
        // The KV holds the prompt and every answer token that went through the model.
        assert!(
            kept >= prompt.len() && kept <= prompt.len() + ans.len(),
            "kept {kept}"
        );
        let mut next = prompt.clone();
        next.extend_from_slice(&ans);
        next.extend_from_slice(&[6, 2, 8, 3]);
        let mut b = e
            .begin_session(next.clone(), &greedy(16), SpecOptions::off())
            .unwrap();
        let reused = b.resume_lingering(&id);
        assert_eq!(reused, kept, "the whole lingering conversation is reused");
        let got = finish(&mut b);
        assert_eq!(
            got,
            fresh(&e, &next, 16),
            "resumed answer differs from a full prefill"
        );
        // One resume per id.
        let mut c = e
            .begin_session(next.clone(), &greedy(16), SpecOptions::off())
            .unwrap();
        assert_eq!(c.resume_lingering(&id), 0, "an id resumes once");
        assert_eq!(finish(&mut c), got);
        checked += 1;
        if checked == 4 {
            break;
        }
    }
    assert!(checked > 0, "vacuous test");
    let st = e.linger_stats();
    assert!(
        st.lingered >= checked as u64 && st.resumed == checked as u64,
        "{st:?}"
    );
}

/// The serial injectable chat path: request 1 lingers, request 2 (the next turn) resumes it, reports the reused
/// tokens and answers exactly like a fresh request.
#[test]
fn serial_chat_follow_up_resumes_the_finished_answer() {
    let s = Scratch::new("serial");
    let e = engine(&s.0);
    let first = vec![user("hello there")];
    let inj = e.new_injector();
    inj.set_linger_secs(60).unwrap();
    let r1 = e
        .generate_chat_injectable(&first, &greedy(12), &inj, |_, _| true)
        .unwrap();
    let (id, kept) = inj.linger_report().expect("linger id");
    assert!(kept >= e.chat_prompt_token_ids(&first).unwrap().len());
    let second = vec![
        user("hello there"),
        ChatMessageInput {
            role: "assistant".into(),
            content: r1.text,
        },
        user("and more"),
    ];
    let inj2 = e.new_injector();
    inj2.set_resume(&id).unwrap();
    let r2 = e
        .generate_chat_injectable(&second, &greedy(12), &inj2, |_, _| true)
        .unwrap();
    let plain = e.generate_chat(&second, &greedy(12), |_, _| true).unwrap();
    assert_eq!(
        r2.token_ids, plain.token_ids,
        "resumed follow-up differs from a fresh request"
    );
    let reused = inj2.resumed_tokens();
    eprintln!(
        "kept {kept}, reused {reused}, second prompt {}",
        e.chat_prompt_token_ids(&second).unwrap().len()
    );
    assert!(
        reused >= e.chat_prompt_token_ids(&first).unwrap().len(),
        "the first turn must not be prefilled again"
    );
}

/// The batching scheduler (tight KV budget, preemption): resumed requests equal fresh ones and report reuse.
#[test]
fn batched_resumes_equal_fresh_requests() {
    let s = Scratch::new("batched");
    let e = Arc::new(engine(&s.0));
    // Finish and linger a few conversations on the session API first.
    let mut cases = Vec::new();
    for i in 0..30u32 {
        let prompt = e.prompt_token_ids(&format!("w{i} x{}", i % 5)).unwrap();
        let mut a = e
            .begin_session(prompt.clone(), &greedy(16), SpecOptions::off())
            .unwrap();
        let ans = finish(&mut a);
        if ans.len() < 2 {
            continue;
        }
        let (id, kept) = a.linger(Duration::from_secs(60)).unwrap();
        let mut next = prompt;
        next.extend_from_slice(&ans);
        next.extend_from_slice(&[6, 2, 8]);
        let want = fresh(&e, &next, 16);
        cases.push((id, kept, next, want));
        if cases.len() == 4 {
            break;
        }
    }
    assert!(!cases.is_empty());
    e.enable_batching(BatchingConfig {
        enabled: true,
        kv_tokens: 192,
        max_running: 4,
        prefill_chunk: 4,
        ..BatchingConfig::default()
    })
    .unwrap();
    let workers: Vec<_> = cases
        .iter()
        .cloned()
        .map(|(id, _, next, _)| {
            let e = Arc::clone(&e);
            std::thread::spawn(move || {
                let inj = e.new_injector();
                inj.set_resume(&id).unwrap();
                let req = e
                    .submit_batched_with_injector(next, &greedy(16), inj.clone())
                    .unwrap();
                let r = req.wait(|_, _| true).unwrap();
                (r.token_ids, inj.resumed_tokens())
            })
        })
        .collect();
    for ((_, kept, next, want), w) in cases.into_iter().zip(workers) {
        let (got, reused) = w.join().unwrap();
        assert_eq!(got, want, "batched resume differs (prompt {next:?})");
        assert_eq!(reused, kept);
    }
    eprintln!("stats {}", e.batching_stats().unwrap().snapshot());
}

/// Misuse and isolation: unknown ids reuse nothing; malformed ids and idle times over the cap are refused; a gate
/// change drops lingering sessions.
#[test]
fn ids_are_capabilities_and_weight_changes_drop_them() {
    let s = Scratch::new("refuse");
    let e = engine(&s.0);
    let inj = e.new_injector();
    assert!(inj.set_linger_secs(MAX_LINGER_SECS + 1).is_err());
    for bad in [
        "",
        "abc",
        &"G".repeat(32),
        &"0".repeat(31),
        "0123456789ABCDEF0123456789abcdef",
    ] {
        assert!(inj.set_resume(bad).is_err(), "accepted {bad:?}");
    }
    let prompt = e.prompt_token_ids("w1 x1").unwrap();
    let mut a = e
        .begin_session(prompt.clone(), &greedy(8), SpecOptions::off())
        .unwrap();
    let ans = finish(&mut a);
    let mut next = prompt.clone();
    next.extend_from_slice(&ans);
    next.push(5);
    // An unknown (well-formed) id reuses nothing.
    let mut b = e
        .begin_session(next.clone(), &greedy(8), SpecOptions::off())
        .unwrap();
    assert_eq!(b.resume_lingering("0123456789abcdef0123456789abcdef"), 0);
    // A prompt that shares nothing reuses nothing (and uses up the id).
    let (id, _) = a.linger(Duration::from_secs(60)).unwrap();
    let mut c = e
        .begin_session(vec![9, 9, 9, 9], &greedy(8), SpecOptions::off())
        .unwrap();
    assert_eq!(c.resume_lingering(&id), 0);
    // A gate change drops lingering sessions (their KV no longer matches the model).
    let (id2, _) = a.linger(Duration::from_secs(60)).unwrap();
    e.set_gate_profile(None);
    let mut d = e
        .begin_session(next.clone(), &greedy(8), SpecOptions::off())
        .unwrap();
    assert_eq!(d.resume_lingering(&id2), 0);
    assert_eq!(finish(&mut d), fresh(&e, &next, 8));
    assert_eq!(e.linger_stats().waiting, 0);
}
