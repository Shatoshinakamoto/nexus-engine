// =============================================================================
// File: crates/nexus-runtime/tests/mpx_rewind_branch.rs
// Purpose: Proves MPX-11 of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md on a deterministic synthetic model:
//   - rewind and replace (V9): a prompt edited while the answer is written restarts the answer, keeps the KV of
//     the shared prefix, and the new answer equals a fresh run on the edited prompt (session API, serial path,
//     batching scheduler with a tight KV budget that can preempt);
//   - branch (V10): a branch taken mid-answer leaves the running answer unchanged, and the branch (context so far
//     plus an injection, resumed from the shared KV) equals a separate run on that context;
//   - misuse is refused (empty or out-of-vocabulary prompts, too many waiting branches).
// Inputs/Outputs: synthetic GGUF compiled into a per-test scratch directory under CARGO_TARGET_TMPDIR (removed on
//                 drop). No network, no real weights.
// Security controls exercised: range-checked ids (CWE-20), bounded queues and waiters (CWE-400), single-use branch
//                              ids (CWE-639).
// Dependencies: `nexus_runtime`, `nexus_ollama` synthetic fixture builders.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::serving::{BatchingConfig, MAX_BRANCH_WAITERS};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("mpx11_{label}_{}_{id}", std::process::id()));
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

fn run_to(s: &mut nexus_runtime::GenSession<'_>, got: &mut Vec<u32>, k: usize) {
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    while got.len() < k && !s.is_done() {
        s.step(&mut |t: u32, _: &str| {
            got.push(t);
            true
        })
        .unwrap();
    }
}

fn fresh(e: &NexusEngine, prompt: &[u32], budget: usize) -> Vec<u32> {
    let mut s = e
        .begin_session(prompt.to_vec(), &greedy(budget), SpecOptions::off())
        .unwrap();
    let mut got = Vec::new();
    run_to(&mut s, &mut got, usize::MAX);
    got
}

/// (original prompt, edited prompt) pairs: the edit keeps the first part and changes the end.
fn edits(e: &NexusEngine, n: usize) -> Vec<(Vec<u32>, Vec<u32>)> {
    let mut out = Vec::new();
    for i in 0..60u32 {
        let a = e
            .prompt_token_ids(&format!("w{i} x{} y{}", i % 5, i % 3))
            .unwrap();
        let mut b = a[..a.len() - 1].to_vec();
        b.extend_from_slice(&[7, 11, 4]);
        if fresh(e, &a, 24).len() >= 12 && fresh(e, &b, 24).len() >= 2 {
            out.push((a, b));
            if out.len() == n {
                break;
            }
        }
    }
    assert!(!out.is_empty(), "no usable prompt: vacuous test");
    out
}

#[test]
fn session_rewind_keeps_the_shared_prefix_and_equals_a_fresh_run() {
    let s = Scratch::new("session");
    let e = engine(&s.0);
    for (a, b) in edits(&e, 4) {
        let mut sess = e
            .begin_session(a.clone(), &greedy(24), SpecOptions::off())
            .unwrap();
        let mut got = Vec::new();
        run_to(&mut sess, &mut got, 6);
        let kept = sess.rewind(b.clone()).unwrap();
        assert_eq!(kept, a.len() - 1, "the shared prefix is kept");
        let mut after = Vec::new();
        run_to(&mut sess, &mut after, usize::MAX);
        assert_eq!(
            after,
            fresh(&e, &b, 24),
            "rewound answer differs from a fresh run"
        );
        // Rewinding to the context so far plus more keeps everything already computed.
        let mut sess = e
            .begin_session(a.clone(), &greedy(24), SpecOptions::off())
            .unwrap();
        let mut got = Vec::new();
        run_to(&mut sess, &mut got, 6);
        let mut longer = a.clone();
        longer.extend_from_slice(&got);
        longer.extend_from_slice(&[5, 9]);
        assert_eq!(sess.rewind(longer.clone()).unwrap(), a.len() + got.len());
        let mut after = Vec::new();
        run_to(&mut sess, &mut after, usize::MAX);
        assert_eq!(after, fresh(&e, &longer, 24));
    }
}

#[test]
fn serial_rewind_restarts_the_answer() {
    let s = Scratch::new("serial");
    let e = engine(&s.0);
    let (a, b) = edits(&e, 1).remove(0);
    // The serial path takes ids through generate_ids_injectable.
    let inj = e.new_injector();
    let mut seen = 0usize;
    let mut client: Vec<u32> = Vec::new();
    let r = e
        .generate_ids_injectable(a.clone(), &greedy(24), &inj, |t, _| {
            // A streaming client drops what it received when told to roll back to 0.
            if inj.undone_at().contains(&0) && seen < 1000 {
                client.clear();
                seen = 1000;
            }
            client.push(t);
            if client.len() == 5 && seen == 0 {
                inj.rewind(&b).unwrap();
                seen = 1;
            }
            true
        })
        .unwrap();
    let want = fresh(&e, &b, 24);
    assert_eq!(
        r.token_ids, want,
        "rewound request differs from a fresh run"
    );
    assert_eq!(inj.rewinds(), 1);
    assert_eq!(inj.undone_at(), vec![0]);
    assert_eq!(client, want, "the client's view after dropping");
}

#[test]
fn batched_rewinds_equal_fresh_runs_under_preemption() {
    let s = Scratch::new("batched");
    let e = Arc::new(engine(&s.0));
    let cases = edits(&e, 5);
    let wants: Vec<Vec<u32>> = cases.iter().map(|(_, b)| fresh(&e, b, 24)).collect();
    e.enable_batching(BatchingConfig {
        enabled: true,
        kv_tokens: 160,
        max_running: 5,
        prefill_chunk: 4,
        ..BatchingConfig::default()
    })
    .unwrap();
    let workers: Vec<_> = cases
        .into_iter()
        .map(|(a, b)| {
            let e = Arc::clone(&e);
            std::thread::spawn(move || {
                let inj = e.new_injector();
                let mut n = 0usize;
                let r = e
                    .generate_ids_injectable(a, &greedy(24), &inj, |_, _| {
                        n += 1;
                        if n == 4 {
                            inj.rewind(&b).unwrap();
                        }
                        true
                    })
                    .unwrap();
                (r.token_ids, inj.rewinds())
            })
        })
        .collect();
    for (w, want) in workers.into_iter().zip(wants) {
        let (got, rewinds) = w.join().unwrap();
        assert_eq!(rewinds, 1);
        assert_eq!(got, want, "batched rewind differs from a fresh run");
    }
    eprintln!("stats {}", e.batching_stats().unwrap().snapshot());
}

/// Branch: the running answer is unchanged; the branch (context so far + injection, resumed from the shared KV)
/// equals a separate run on that context. Serial and batched.
fn branch_case(e: &NexusEngine) {
    let (a, _) = edits(e, 1).remove(0);
    let plain = fresh(e, &a, 24);
    let inj = e.new_injector();
    let mut n = 0usize;
    let mut rx = None;
    let r = e
        .generate_ids_injectable(a.clone(), &greedy(24), &inj, |_, _| {
            n += 1;
            if n == 5 {
                rx = Some(inj.request_branch().unwrap());
            }
            true
        })
        .unwrap();
    assert_eq!(r.token_ids, plain, "the branch changed the running answer");
    let point = rx.unwrap().recv().unwrap().expect("dense model branches");
    assert!(point.tokens.starts_with(&a));
    let m = point.tokens.len() - a.len();
    assert!(
        m >= 5 && point.tokens[a.len()..] == plain[..m],
        "branch point is the answer so far"
    );
    let mut ids = point.tokens.clone();
    ids.extend_from_slice(&[6, 2, 8]);
    let inj2 = e.new_injector();
    inj2.set_resume(&point.id).unwrap();
    let r2 = e
        .generate_ids_injectable(ids.clone(), &point.params, &inj2, |_, _| true)
        .unwrap();
    assert_eq!(
        r2.token_ids,
        fresh(e, &ids, 24),
        "branch differs from a separate run"
    );
    assert_eq!(
        inj2.resumed_tokens(),
        point.tokens.len(),
        "the branch reuses the shared KV"
    );
}

#[test]
fn branch_leaves_the_answer_and_equals_a_separate_run() {
    let s = Scratch::new("branch");
    let e = Arc::new(engine(&s.0));
    branch_case(&e);
    e.enable_batching(BatchingConfig {
        enabled: true,
        kv_tokens: 256,
        max_running: 4,
        ..BatchingConfig::default()
    })
    .unwrap();
    branch_case(&e);
}

/// LAT-23: a branch asked for after a batched request ended gets a closed channel at once, never a receiver that
/// blocks forever (the scheduler only queues token callbacks, so it can finish before the caller asks).
#[test]
fn a_branch_asked_after_a_batched_request_ended_does_not_block() {
    let s = Scratch::new("late-branch");
    let e = Arc::new(engine(&s.0));
    e.enable_batching(BatchingConfig {
        enabled: true,
        kv_tokens: 256,
        max_running: 4,
        ..BatchingConfig::default()
    })
    .unwrap();
    let a = e.prompt_token_ids("w1 x1").unwrap();
    let inj = e.new_injector();
    e.generate_ids_injectable(a, &greedy(8), &inj, |_, _| true)
        .unwrap();
    let rx = inj.request_branch().unwrap();
    assert!(matches!(
        rx.recv_timeout(std::time::Duration::from_secs(5)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    ));
}

#[test]
fn misuse_is_refused() {
    let s = Scratch::new("refuse");
    let e = engine(&s.0);
    let vocab = e.manifest().architecture.vocab_size as u32;
    let inj = e.new_injector();
    assert!(inj.rewind(&[]).is_err());
    assert!(inj.rewind(&[vocab]).is_err());
    let mut rxs = Vec::new();
    for _ in 0..MAX_BRANCH_WAITERS {
        rxs.push(inj.request_branch().unwrap());
    }
    assert!(inj.request_branch().is_err(), "branch waiters are bounded");
    let a = e.prompt_token_ids("w1 x1").unwrap();
    let mut sess = e.begin_session(a, &greedy(8), SpecOptions::off()).unwrap();
    assert!(sess.rewind(Vec::new()).is_err());
    assert!(sess.rewind(vec![vocab + 1]).is_err());
}
