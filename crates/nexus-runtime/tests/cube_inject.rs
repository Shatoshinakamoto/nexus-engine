// =============================================================================
// File: crates/nexus-runtime/tests/cube_inject.rs
// Purpose: Proves task RCR-4 of the Rubik's Cube runtime (Safe Mutation Windows): tokens injected into a running
//          session at a step boundary give exactly the continuation of a session whose prompt already held those
//          tokens at that point (positions and KV are continued, nothing is recomputed), for attention and SSM
//          models; a sibling session is unaffected; misuse is refused. Part 2: injection into a request served by
//          the continuous-batching scheduler equals the serial run, including replay after recompute preemption.
// Inputs/Outputs: Deterministic synthetic models compiled into a per-test scratch directory under
//                 CARGO_TARGET_TMPDIR (removed on drop). No network, no real weights.
// Security controls exercised: bounded mailbox, vocabulary range check, refusal after the session ended
//   (CWE-20, CWE-400).
// Dependencies: `nexus_runtime`, `nexus_ollama` synthetic fixture builders.
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_transformer_gguf, compile_gguf, compile_safetensors, CompileOptions,
    QuantPolicy,
};
use nexus_runtime::serving::BatchingConfig;
use nexus_runtime::{GenParams, NexusEngine, SpecOptions, MAX_INJECT_TOKENS};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("inject_{label}_{}_{id}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn opts() -> CompileOptions {
    CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    }
}

fn models(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let dense = dir.join("dense.nexus");
    compile_gguf(&src, &dense, &opts()).unwrap();
    let mut out = vec![("dense", dense)];
    for (label, build) in [
        ("mamba", build_synthetic_mamba_safetensors as fn(&Path) -> _),
        ("hybrid", build_synthetic_hybrid_safetensors),
    ] {
        let s = dir.join(format!("{label}_st"));
        build(&s).unwrap();
        let p = dir.join(format!("{label}.nexus"));
        compile_safetensors(&s, &p, &opts()).unwrap();
        out.push((label, p));
    }
    out
}

fn params(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

/// Greedy-generates up to `steps` tokens (fewer if the session ends) and returns them.
fn run_steps(s: &mut nexus_runtime::GenSession<'_>, steps: usize) -> Vec<u32> {
    let mut got = Vec::new();
    for _ in 0..steps {
        if s.is_done() {
            break;
        }
        let mut cb = |t: u32, _: &str| {
            got.push(t);
            true
        };
        s.step(&mut cb).unwrap();
    }
    got
}

/// RCR-4 core property: inject-at-boundary == prompt that already contained the tokens.
#[test]
fn injected_tokens_continue_exactly_like_a_longer_prompt() {
    let scratch = Scratch::new("equiv");
    let mut compared = Vec::new();
    for (label, path) in models(scratch.path()) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let prompt: Vec<u32> = vec![4, 9, 3, 7, 5];
        let delta: Vec<u32> = vec![6, 2, 8];

        // A: generate 3 tokens, inject, continue.
        let mut a = engine
            .begin_session(prompt.clone(), &params(12), SpecOptions::off())
            .unwrap();
        while a.needs_prefill() {
            a.prefill(64).unwrap();
        }
        let before = run_steps(&mut a, 3);
        if before.len() < 3 || a.is_done() {
            continue; // the synthetic model hit a stop token early; nothing to compare for this family
        }
        a.inject_tokens(&delta).unwrap();
        assert_eq!(a.pending_injection(), 3);
        let after_a = run_steps(&mut a, 9);
        assert_eq!(a.injected_tokens(), 3, "{label}");
        assert_eq!(a.pending_injection(), 0, "{label}");

        // B: the same context as one prompt.
        let mut long = prompt.clone();
        long.extend_from_slice(&before);
        long.extend_from_slice(&delta);
        let mut b = engine
            .begin_session(long, &params(9), SpecOptions::off())
            .unwrap();
        while b.needs_prefill() {
            b.prefill(64).unwrap();
        }
        let after_b = run_steps(&mut b, 9);
        assert!(
            !after_a.is_empty(),
            "{label}: nothing generated after the injection"
        );
        assert_eq!(
            after_a, after_b,
            "{label}: injected continuation differs from the long-prompt run"
        );
        compared.push(label);
    }
    eprintln!("compared families: {compared:?}");
    assert!(
        compared.contains(&"dense"),
        "the dense family must be compared"
    );
}

/// Injecting into one session leaves a sibling session's output unchanged.
#[test]
fn injection_does_not_touch_other_sessions() {
    let scratch = Scratch::new("sibling");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let solo = {
        let mut s = engine
            .begin_session(vec![5, 1, 9], &params(8), SpecOptions::off())
            .unwrap();
        while s.needs_prefill() {
            s.prefill(64).unwrap();
        }
        run_steps(&mut s, 8)
    };
    let mut a = engine
        .begin_session(vec![4, 9, 3], &params(8), SpecOptions::off())
        .unwrap();
    let mut b = engine
        .begin_session(vec![5, 1, 9], &params(8), SpecOptions::off())
        .unwrap();
    while a.needs_prefill() {
        a.prefill(64).unwrap();
    }
    while b.needs_prefill() {
        b.prefill(64).unwrap();
    }
    let mut got_b = Vec::new();
    for i in 0..8 {
        if i == 2 && !a.is_done() {
            a.inject_tokens(&[7, 7, 2]).unwrap();
        }
        run_steps(&mut a, 1);
        got_b.extend(run_steps(&mut b, 1));
    }
    assert_eq!(got_b, solo);
}

/// Misuse is refused: empty, out-of-vocabulary, oversized mailbox, ended session.
#[test]
fn injection_misuse_fails_closed() {
    let scratch = Scratch::new("misuse");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let mut s = engine
        .begin_session(vec![4, 9, 3], &params(2), SpecOptions::off())
        .unwrap();
    assert!(s.inject_tokens(&[]).is_err());
    assert!(s.inject_tokens(&[u32::MAX]).is_err());
    let big = vec![1u32; MAX_INJECT_TOKENS + 1];
    assert!(s.inject_tokens(&big).is_err());
    assert_eq!(
        s.pending_injection(),
        0,
        "refused injections leave the mailbox empty"
    );
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    run_steps(&mut s, 10);
    assert!(s.is_done());
    assert!(s.inject_tokens(&[4]).is_err());
}

/// Serial reference for the batched tests: one `GenSession` that applies each `(at, ids)` injection of `plan`
/// once `at` tokens have been emitted (the same step-boundary rule the batching scheduler uses).
fn serial_with_injection(
    engine: &NexusEngine,
    prompt: Vec<u32>,
    p: &GenParams,
    plan: &[(usize, Vec<u32>)],
) -> Vec<u32> {
    let mut s = engine.begin_session(prompt, p, SpecOptions::off()).unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let produced = std::cell::Cell::new(0usize);
    let mut cb = |_: u32, _: &str| {
        produced.set(produced.get() + 1);
        true
    };
    let mut next = 0usize;
    loop {
        while next < plan.len() && plan[next].0 == produced.get() && !s.is_done() {
            s.inject_tokens(&plan[next].1).unwrap();
            next += 1;
        }
        if s.is_done() {
            break;
        }
        s.step(&mut cb).unwrap();
    }
    assert_eq!(
        next,
        plan.len(),
        "every batched injection point must be reached serially"
    );
    s.finish(&mut cb).token_ids
}

/// RCR-4 part 2: injecting into a request served by the continuous-batching scheduler (other requests sharing
/// each batched pass, a KV budget tight enough to force recompute preemption) gives exactly the output of a
/// serial session that injected at the same emitted-token count.
#[test]
fn batched_injection_matches_serial_even_with_preemption() {
    let scratch = Scratch::new("batched");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = std::sync::Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    let vocab = engine.manifest().architecture.vocab_size as u32;
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            kv_tokens: 256,
            max_running: 6,
            prefill_chunk: 4,
            ..BatchingConfig::default()
        })
        .unwrap();
    let p = params(40);
    let prompts: Vec<Vec<u32>> = (0..6u32)
        .map(|k| {
            (0..16u32)
                .map(|i| (3 + 7 * k + 5 * i) % (vocab - 4) + 2)
                .collect()
        })
        .collect();
    let delta: Vec<u32> = vec![6 % vocab, 2 % vocab, 8 % vocab];
    let workers: Vec<_> = prompts
        .iter()
        .cloned()
        .map(|prompt| {
            let e = std::sync::Arc::clone(&engine);
            let p = p.clone();
            let delta = delta.clone();
            std::thread::spawn(move || {
                let req = e.submit_batched(prompt, &p).unwrap();
                let inj = req.injector();
                let mut seen = 0usize;
                let r = req
                    .wait(|_, _| {
                        seen += 1;
                        if seen == 3 {
                            // Injected from the caller's thread while the scheduler keeps decoding.
                            inj.inject(&delta).unwrap();
                        }
                        true
                    })
                    .unwrap();
                (r.token_ids, inj.applied_at())
            })
        })
        .collect();
    let mut compared = 0;
    for (prompt, w) in prompts.into_iter().zip(workers) {
        let (got, applied_at) = w.join().unwrap();
        let plan: Vec<(usize, Vec<u32>)> = applied_at.iter().map(|&a| (a, delta.clone())).collect();
        assert!(applied_at.len() <= 1, "one injection was queued");
        if let Some(&a) = applied_at.first() {
            assert!(a >= 3, "applied before the caller asked: {a}");
            compared += 1;
        }
        let want = serial_with_injection(&engine, prompt, &p, &plan);
        assert_eq!(
            got, want,
            "batched injection differs from the serial run (applied at {applied_at:?})"
        );
    }
    assert!(
        compared > 0,
        "no request lived long enough to take an injection: vacuous test"
    );
    let st = engine.batching_stats().unwrap();
    eprintln!(
        "compared {compared} injected requests; stats {}",
        st.snapshot()
    );
    assert!(
        st.preempted.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "budget was not tight enough to exercise preemption"
    );
    assert!(
        st.injections_replayed
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0,
        "no injected request was preempted: replay after recompute was not exercised"
    );
}

/// Batched injection misuse is refused before anything is queued.
#[test]
fn batched_injection_misuse_fails_closed() {
    let scratch = Scratch::new("batched_misuse");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = std::sync::Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    // Batching off: submit_batched is refused.
    assert!(engine.submit_batched(vec![4, 9, 3], &params(4)).is_err());
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            ..BatchingConfig::default()
        })
        .unwrap();
    let req = engine.submit_batched(vec![4, 9, 3], &params(4)).unwrap();
    let inj = req.injector();
    assert!(inj.inject(&[]).is_err());
    assert!(inj.inject(&[u32::MAX]).is_err());
    assert!(inj.inject(&vec![1u32; MAX_INJECT_TOKENS + 1]).is_err());
    let _ = req.wait(|_, _| true).unwrap();
    assert!(
        inj.applied_at().is_empty(),
        "refused injections are never applied"
    );
}

/// RCR-4 part 3 engine path: `generate_chat_injectable` gives the same output serially and through the batching
/// scheduler, and an injection queued before the call enters right after the prompt (applied at 0 tokens), which
/// equals a session whose prompt already held it.
#[test]
fn chat_injectable_matches_across_paths_and_a_longer_prompt() {
    use nexus_runtime::ChatMessageInput;
    let scratch = Scratch::new("chat_inj");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let messages = vec![ChatMessageInput {
        role: "user".into(),
        content: "hello there".into(),
    }];
    let p = params(12);
    let delta: Vec<u32> = vec![6, 2, 8];
    let run = |batched: bool| {
        let engine = std::sync::Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
        if batched {
            engine
                .enable_batching(BatchingConfig {
                    enabled: true,
                    ..BatchingConfig::default()
                })
                .unwrap();
        }
        let inj = engine.new_injector();
        inj.inject(&delta).unwrap();
        assert_eq!(inj.pending(), 1);
        let r = engine
            .generate_chat_injectable(&messages, &p, &inj, |_, _| true)
            .unwrap();
        assert_eq!(inj.pending(), 0);
        (r.token_ids, inj.applied_at())
    };
    let (serial, serial_at) = run(false);
    let (batched, batched_at) = run(true);
    assert_eq!(serial_at, vec![0]);
    assert_eq!(batched_at, vec![0]);
    assert_eq!(
        serial, batched,
        "serial and batched injectable chats differ"
    );
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let mut long = engine.chat_prompt_token_ids(&messages).unwrap();
    long.extend_from_slice(&delta);
    let mut s = engine.begin_session(long, &p, SpecOptions::off()).unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    assert_eq!(serial, s.finish(&mut cb).token_ids);
}

/// Barge-in support: a `Canceller` used from another thread ends a batched request at its next step boundary with
/// finish reason "cancelled"; cancelling at once stops it before it decodes much; other requests are unaffected.
#[test]
fn batched_request_cancels_from_another_thread() {
    let scratch = Scratch::new("cancel");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = std::sync::Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            ..BatchingConfig::default()
        })
        .unwrap();
    let want = {
        let mut s = engine
            .begin_session(vec![5, 1, 9], &params(8), SpecOptions::off())
            .unwrap();
        while s.needs_prefill() {
            s.prefill(64).unwrap();
        }
        run_steps(&mut s, 8)
    };
    let long = params(400);
    // Cancelled at once, before waiting.
    let req = engine.submit_batched(vec![4, 9, 3], &long).unwrap();
    let sibling = engine.submit_batched(vec![5, 1, 9], &params(8)).unwrap();
    req.cancel();
    req.cancel(); // idempotent
    let r = req.wait(|_, _| true).unwrap();
    assert_eq!(r.finish_reason, "cancelled");
    assert!(r.generated_tokens < 400);
    // Cancelled from another thread while `wait` blocks.
    let req = engine.submit_batched(vec![4, 9, 3], &long).unwrap();
    let c = req.canceller();
    let mut n = 0usize;
    let r = req
        .wait(|_, _| {
            n += 1;
            if n == 3 {
                let c = c.clone();
                std::thread::spawn(move || c.cancel()).join().unwrap();
            }
            true
        })
        .unwrap();
    assert!(c.is_cancelled());
    assert_eq!(r.finish_reason, "cancelled");
    assert!(r.generated_tokens >= 3 && r.generated_tokens < 400);
    // The sibling submitted alongside was not touched.
    assert_eq!(sibling.wait(|_, _| true).unwrap().token_ids, want);
}

/// NTI-131: with continuous batching, a request whose client has gone (the waiting thread's `request_cancel` probe
/// says so) ends even while no token reaches its caller: queued behind a full running set it leaves the queue
/// (`withdrawn`, finish reason "cancelled", nothing generated) and never takes a slot; running, it stops at its
/// next step boundary. A request whose client is still there is not touched.
#[test]
fn batched_request_stops_when_its_client_is_gone() {
    let scratch = Scratch::new("gone");
    let src = scratch.path().join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let path = scratch.path().join("dense.nexus");
    compile_gguf(&src, &path, &opts()).unwrap();
    let engine = std::sync::Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            max_running: 1,
            ..BatchingConfig::default()
        })
        .unwrap();
    // A long request holds the only running slot.
    let blocker = engine.submit_batched(vec![4, 9, 3], &params(4000)).unwrap();
    let stop_blocker = blocker.canceller();
    // Its reader is slow, so the scheduler paces it (LAT-23) and it keeps the slot while the probe is looked at.
    let blocker_thread = std::thread::spawn(move || {
        blocker
            .wait(|_, _| {
                std::thread::sleep(std::time::Duration::from_millis(5));
                true
            })
            .unwrap()
    });
    // Queued behind it; its client has gone (the probe is set on the thread that waits, as the server does).
    let queued = engine.submit_batched(vec![5, 1, 9], &params(8)).unwrap();
    let r = {
        let _gone = nexus_runtime::request_cancel::CancelGuard::set(|| true);
        // The caller's own callback never says stop: only the probe can end it.
        queued.wait(|_, _| true).unwrap()
    };
    assert_eq!(r.finish_reason, "cancelled");
    assert_eq!(r.generated_tokens, 0);
    let withdrawn = engine
        .batching_stats()
        .unwrap()
        .withdrawn
        .load(Ordering::Relaxed);
    // The blocker, whose client is still there, kept running and ends only on its own cancel (or its own end of
    // text: the synthetic model may stop early, and then the queued request was admitted and stopped at its first
    // step boundary instead of being withdrawn; both ways it generated nothing).
    stop_blocker.cancel();
    let b = blocker_thread.join().unwrap();
    assert!(b.generated_tokens > 0);
    if b.finish_reason == "cancelled" {
        assert_eq!(withdrawn, 1);
    }
    // A running request whose client goes ends at its next step boundary, far short of its budget.
    let running = engine.submit_batched(vec![4, 9, 3], &params(4000)).unwrap();
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probe_flag = std::sync::Arc::clone(&flag);
    let _gone =
        nexus_runtime::request_cancel::CancelGuard::set(move || probe_flag.load(Ordering::Relaxed));
    let mut seen = 0usize;
    let r = running
        .wait(|_, _| {
            seen += 1;
            if seen == 2 {
                flag.store(true, Ordering::Relaxed);
            }
            true
        })
        .unwrap();
    assert_eq!(r.finish_reason, "cancelled");
    assert!(r.generated_tokens < 4000, "{}", r.generated_tokens);
}
