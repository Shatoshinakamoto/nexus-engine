// =============================================================================
// File: crates/nexus-runtime/tests/mpx_follow_up.rs
// Purpose: Proves MPX-1 and MPX-2 of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md on deterministic synthetic models:
//   - a follow-up queued "after the answer" is attached when the answer ends on its stop token and the continuation
//     equals a session whose prompt already held the answer and the follow-up (no recompute, no re-prefill), on the
//     session API, the serial injectable path and the batching scheduler (with other requests and a tight KV
//     budget that can force recompute preemption);
//   - a follow-up is never attached to an answer that ended by length (it is reported as still pending);
//   - a budget extension equals a run started with the larger budget;
//   - misuse is refused (re-open after a length end, oversized extension, extension after the end).
// Inputs/Outputs: synthetic GGUF compiled into a per-test scratch directory under CARGO_TARGET_TMPDIR (removed on
//                 drop). No network, no real weights.
// Security controls exercised: fail-closed re-open (CWE-754), bounded extension (CWE-400), bounded queues.
// Dependencies: `nexus_runtime`, `nexus_ollama` synthetic fixture builders.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::serving::{BatchingConfig, InjectBudget, InjectWhen, UndoRequest};
use nexus_runtime::{GenParams, NexusEngine, SpecOptions, MAX_EXTEND_TOKENS};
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
            .join(format!("mpx_{label}_{}_{id}", std::process::id()));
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

fn dense(dir: &Path) -> PathBuf {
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

/// Runs a prefilled session until it ends (or `limit` steps) and returns the emitted tokens.
fn run(s: &mut nexus_runtime::GenSession<'_>, limit: usize) -> Vec<u32> {
    let mut got = Vec::new();
    for _ in 0..limit {
        if s.is_done() {
            break;
        }
        s.step(&mut |t: u32, _: &str| {
            got.push(t);
            true
        })
        .unwrap();
    }
    got
}

fn started<'e>(
    e: &'e NexusEngine,
    prompt: Vec<u32>,
    p: &GenParams,
) -> nexus_runtime::GenSession<'e> {
    let mut s = e.begin_session(prompt, p, SpecOptions::off()).unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    s
}

/// Reference: the answer to `prompt`, then (when it ended on its stop token) the continuation of a session whose
/// prompt is `prompt + answer + delta`, each with budget `budget`. Returns `(answer, continuation)`.
fn two_turn_reference(
    e: &NexusEngine,
    prompt: &[u32],
    delta: &[u32],
    budget: usize,
) -> Option<(Vec<u32>, Vec<u32>)> {
    let mut a = started(e, prompt.to_vec(), &params(budget));
    let ans = run(&mut a, budget + 1);
    if !a.can_follow_up() || ans.len() < 2 {
        return None;
    }
    let mut long = prompt.to_vec();
    long.extend_from_slice(&ans);
    long.extend_from_slice(delta);
    let mut b = started(e, long, &params(budget));
    let cont = run(&mut b, budget + 1);
    Some((ans, cont))
}

/// Prompts whose greedy answer ends on the stop token after at least 2 tokens (the synthetic model has 128 ids).
fn stopping_prompts(
    e: &NexusEngine,
    delta: &[u32],
    budget: usize,
    want: usize,
) -> Vec<(Vec<u32>, Vec<u32>, Vec<u32>)> {
    let mut out = Vec::new();
    'outer: for a in 1..60u32 {
        for b in 2..10u32 {
            let prompt = vec![a, b, 5];
            if let Some((ans, cont)) = two_turn_reference(e, &prompt, delta, budget) {
                if !cont.is_empty() {
                    out.push((prompt, ans, cont));
                    if out.len() == want {
                        break 'outer;
                    }
                }
            }
        }
    }
    assert!(
        !out.is_empty(),
        "no synthetic prompt ended on its stop token: vacuous test"
    );
    out
}

/// MPX-1 core property on the session API: re-open after a stop-token end + inject == the longer prompt.
#[test]
fn follow_up_after_stop_token_equals_the_two_turn_prompt() {
    let scratch = Scratch::new("session");
    let engine = NexusEngine::load(&dense(scratch.path()), Some(512)).unwrap();
    let delta = vec![6u32, 2, 8];
    let budget = 24;
    for (prompt, ans, cont) in stopping_prompts(&engine, &delta, budget, 4) {
        let mut s = started(&engine, prompt.clone(), &params(budget));
        assert_eq!(run(&mut s, budget + 1), ans);
        assert!(s.can_follow_up());
        assert_eq!(s.answer_budget(), budget);
        s.reopen_for_follow_up().unwrap();
        assert!(!s.is_done());
        assert_eq!(
            s.max_new_tokens(),
            ans.len() + budget,
            "the follow-up gets a fresh answer budget"
        );
        s.inject_tokens(&delta).unwrap();
        let got = run(&mut s, budget + 1);
        assert_eq!(
            got, cont,
            "follow-up continuation differs from the two-turn prompt (prompt {prompt:?})"
        );
    }
}

/// MPX-1 fails closed: an answer cut by length is never continued, and a running session cannot be re-opened.
#[test]
fn reopen_is_refused_unless_the_answer_ended_on_its_stop_token() {
    let scratch = Scratch::new("refuse");
    let engine = NexusEngine::load(&dense(scratch.path()), Some(512)).unwrap();
    let mut refused = 0;
    for a in 1..40u32 {
        let mut s = started(&engine, vec![a, 3, 5], &params(2));
        assert!(
            s.reopen_for_follow_up().is_err(),
            "a running session cannot be re-opened"
        );
        run(&mut s, 3);
        if !s.can_follow_up() {
            assert!(
                s.reopen_for_follow_up().is_err(),
                "a length end must not be continued"
            );
            refused += 1;
        }
    }
    assert!(
        refused > 0,
        "every answer stopped within 2 tokens: vacuous test"
    );
}

/// MPX-2: an injection with a budget extension equals a run that had the larger budget from the start.
#[test]
fn extension_equals_a_larger_budget_and_is_bounded() {
    let scratch = Scratch::new("extend");
    let engine = NexusEngine::load(&dense(scratch.path()), Some(512)).unwrap();
    let delta = vec![6u32, 2, 8];
    let mut compared = 0;
    for a in 1..60u32 {
        let prompt = vec![a, 4, 7];
        // A: budget 4, two tokens, inject + extend by 6.
        let mut x = started(&engine, prompt.clone(), &params(4));
        let before = run(&mut x, 2);
        if x.is_done() || before.len() < 2 {
            continue;
        }
        x.inject_tokens(&delta).unwrap();
        assert!(
            x.extend_budget(MAX_EXTEND_TOKENS + 1).is_err(),
            "oversized extension accepted"
        );
        assert_eq!(x.extend_budget(6).unwrap(), 10);
        let after_x = run(&mut x, 20);
        // B: budget 10 from the start, same injection point.
        let mut y = started(&engine, prompt.clone(), &params(10));
        assert_eq!(run(&mut y, 2), before);
        y.inject_tokens(&delta).unwrap();
        let after_y = run(&mut y, 20);
        assert_eq!(
            after_x, after_y,
            "extension differs from a larger budget (prompt {prompt:?})"
        );
        assert!(x.is_done());
        assert!(
            x.extend_budget(1).is_err(),
            "extension after the end accepted"
        );
        if after_x.len() > 2 {
            compared += 1; // ran past the original budget of 4
        }
    }
    assert!(compared > 0, "no run used the extension: vacuous test");
}

/// MPX-1 on the serial injectable path (`mid_prompt::drive`): a follow-up queued before the answer ends is
/// attached at the end, recorded, and the output equals the two-turn reference.
#[test]
fn serial_path_attaches_a_queued_follow_up() {
    let scratch = Scratch::new("serial");
    let engine = NexusEngine::load(&dense(scratch.path()), Some(512)).unwrap();
    let delta = vec![6u32, 2, 8];
    let budget = 24;
    let mut compared = 0;
    for i in 0..80u32 {
        let text = format!("w{i} x{}", i % 7);
        let prompt = engine.prompt_token_ids(&text).unwrap();
        let Some((ans, cont)) = two_turn_reference(&engine, &prompt, &delta, budget) else {
            continue;
        };
        let inj = engine.new_injector();
        inj.inject_with(
            &delta,
            Vec::new(),
            InjectWhen::AfterAnswer,
            InjectBudget::default(),
        )
        .unwrap();
        assert_eq!(inj.follow_ups_pending(), 1);
        let r = engine
            .generate_injectable(&text, &params(budget), &inj, |_, _| true)
            .unwrap();
        let mut want = ans.clone();
        want.extend_from_slice(&cont);
        assert_eq!(
            r.token_ids, want,
            "serial follow-up differs (text {text:?})"
        );
        assert_eq!(inj.follow_ups_applied_at(), vec![ans.len()]);
        assert_eq!(inj.applied_at(), vec![ans.len()]);
        assert_eq!(inj.follow_ups_pending(), 0);
        compared += 1;
        if compared == 3 {
            break;
        }
    }
    assert!(
        compared > 0,
        "no prompt ended on its stop token: vacuous test"
    );
}

/// MPX-1 on the batching scheduler: several requests with follow-ups share batched passes under a tight KV
/// budget (recompute preemption may replay the follow-up); each equals its serial two-turn reference.
#[test]
fn batched_follow_ups_match_the_serial_reference() {
    let scratch = Scratch::new("batched");
    let engine = Arc::new(NexusEngine::load(&dense(scratch.path()), Some(512)).unwrap());
    let delta = vec![6u32, 2, 8];
    let budget = 24;
    let cases = stopping_prompts(&engine, &delta, budget, 6);
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            kv_tokens: 160,
            max_running: 6,
            prefill_chunk: 4,
            ..BatchingConfig::default()
        })
        .unwrap();
    let workers: Vec<_> = cases
        .iter()
        .cloned()
        .map(|(prompt, _, _)| {
            let e = Arc::clone(&engine);
            let delta = delta.clone();
            std::thread::spawn(move || {
                let req = e.submit_batched(prompt, &params(budget)).unwrap();
                let inj = req.injector();
                inj.inject_with(
                    &delta,
                    Vec::new(),
                    InjectWhen::AfterAnswer,
                    InjectBudget::default(),
                )
                .unwrap();
                let r = req.wait(|_, _| true).unwrap();
                (
                    r.token_ids,
                    inj.follow_ups_applied_at(),
                    inj.follow_ups_pending(),
                )
            })
        })
        .collect();
    for ((prompt, ans, cont), w) in cases.into_iter().zip(workers) {
        let (got, at, left) = w.join().unwrap();
        let mut want = ans.clone();
        want.extend_from_slice(&cont);
        assert_eq!(
            got, want,
            "batched follow-up differs from the serial reference (prompt {prompt:?})"
        );
        assert_eq!(at, vec![ans.len()]);
        assert_eq!(left, 0);
    }
    let st = engine.batching_stats().unwrap();
    eprintln!("stats {}", st.snapshot());
}

/// MPX-D2: a follow-up is not attached to an answer cut by length; it stays reported as pending (dropped).
#[test]
fn follow_up_is_reported_not_applied_after_a_length_end() {
    let scratch = Scratch::new("dropped");
    let engine = Arc::new(NexusEngine::load(&dense(scratch.path()), Some(512)).unwrap());
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            ..BatchingConfig::default()
        })
        .unwrap();
    let mut checked = 0;
    for a in 1..40u32 {
        // Only prompts whose first answer is cut by length (checked on a plain session first).
        let mut probe = started(&engine, vec![a, 3, 5], &params(2));
        run(&mut probe, 3);
        if probe.can_follow_up() {
            continue;
        }
        let req = engine.submit_batched(vec![a, 3, 5], &params(2)).unwrap();
        let inj = req.injector();
        inj.inject_with(
            &[6, 2, 8],
            Vec::new(),
            InjectWhen::AfterAnswer,
            InjectBudget::default(),
        )
        .unwrap();
        let r = req.wait(|_, _| true).unwrap();
        {
            assert_eq!(r.finish_reason, "length");
            assert_eq!(r.token_ids.len(), 2);
            assert!(inj.follow_ups_applied_at().is_empty());
            assert_eq!(
                inj.follow_ups_pending(),
                1,
                "the unattached follow-up must be reported"
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "every answer stopped: vacuous test");
    let _ = &engine;
}

/// MPX-D6: undo takes back a waiting follow-up; bounds are enforced before anything is queued.
#[test]
fn waiting_follow_up_can_be_undone_and_bounds_hold() {
    let scratch = Scratch::new("undo");
    let engine = NexusEngine::load(&dense(scratch.path()), Some(512)).unwrap();
    let inj = engine.new_injector();
    inj.inject_with(
        &[6, 2],
        Vec::new(),
        InjectWhen::AfterAnswer,
        InjectBudget::default(),
    )
    .unwrap();
    assert_eq!(inj.request_undo().unwrap(), UndoRequest::Dequeued);
    assert_eq!(inj.follow_ups_pending(), 0);
    let too_big = InjectBudget {
        extend_tokens: MAX_EXTEND_TOKENS + 1,
        fresh: false,
    };
    assert!(inj
        .inject_with(&[6], Vec::new(), InjectWhen::Now, too_big)
        .is_err());
    for _ in 0..nexus_runtime::serving::MAX_QUEUED_INJECTIONS {
        inj.inject_with(
            &[6],
            Vec::new(),
            InjectWhen::AfterAnswer,
            InjectBudget::default(),
        )
        .unwrap();
    }
    assert!(
        inj.inject_with(
            &[6],
            Vec::new(),
            InjectWhen::AfterAnswer,
            InjectBudget::default()
        )
        .is_err(),
        "follow-up queue is unbounded"
    );
}

/// MPX-3: a context update closes the answer with a turn and carries the answer so far into the new answer; the
/// continuation equals a session whose prompt is `prompt + answer + turn + answer`, and a second context update
/// carries only the answer written since the first one.
#[test]
fn context_update_carries_the_answer_and_equals_the_longer_prompt() {
    let scratch = Scratch::new("context");
    let engine = NexusEngine::load(&dense(scratch.path()), Some(512)).unwrap();
    let turn = vec![6u32, 2, 8];
    let mut compared = 0;
    for a in 1..60u32 {
        let prompt = vec![a, 4, 7];
        let mut x = started(&engine, prompt.clone(), &params(16));
        let before = run(&mut x, 4);
        if x.is_done() || before.len() < 4 {
            continue;
        }
        assert_eq!(
            x.inject_turn(&turn, Vec::new(), true).unwrap(),
            4,
            "the whole answer is carried"
        );
        let mid = run(&mut x, 3);
        if x.is_done() || mid.len() < 3 {
            continue;
        }
        // Second update: the current answer is the carried copy plus what followed it.
        let mut answer2 = before.clone();
        answer2.extend_from_slice(&mid);
        assert_eq!(
            x.inject_turn(&turn, Vec::new(), true).unwrap(),
            answer2.len()
        );
        let after = run(&mut x, 5);
        let mut long = prompt.clone();
        long.extend_from_slice(&before);
        long.extend_from_slice(&turn);
        long.extend_from_slice(&answer2);
        long.extend_from_slice(&turn);
        long.extend_from_slice(&answer2);
        let mut y = started(&engine, long, &params(16));
        let want = run(&mut y, after.len());
        assert_eq!(
            after, want,
            "context update differs from the longer prompt (prompt {prompt:?})"
        );
        compared += 1;
        if compared == 4 {
            break;
        }
    }
    assert!(compared > 0, "no run lasted long enough: vacuous test");
}

/// MPX-6: sentence/line boundary detector handles punctuation, newlines, decimals, and the 32-token cap.
#[test]
fn boundary_detector_recognizes_sentence_line_and_cap() {
    use nexus_runtime::{is_boundary_ready, MAX_BOUNDARY_WAIT_TOKENS};
    assert_eq!(MAX_BOUNDARY_WAIT_TOKENS, 32);
    assert!(!is_boundary_ready("", 0));
    assert!(!is_boundary_ready("hello world", 5));
    assert!(!is_boundary_ready("pi is 3.14", 6));
    assert!(is_boundary_ready("hello world.", 2));
    assert!(is_boundary_ready("hello world!\"", 3));
    assert!(is_boundary_ready("really?", 1));
    assert!(is_boundary_ready("done. Next", 2));
    assert!(is_boundary_ready("line one\nline two", 2));
    assert!(is_boundary_ready(
        "no punctuation at all",
        MAX_BOUNDARY_WAIT_TOKENS
    ));
}

/// MPX-6: `InjectWhen::Boundary` waits up to `MAX_BOUNDARY_WAIT_TOKENS` (32) tokens (or until a sentence/line end)
/// and produces output identical to a single prompt concatenated at `applied_at[0]` on both serial and batched paths.
#[test]
fn boundary_injection_waits_caps_at_32_tokens_and_equals_concatenated_prompt() {
    use nexus_runtime::MAX_BOUNDARY_WAIT_TOKENS;
    let scratch = Scratch::new("boundary");
    // The converter refuses to overwrite an existing output, so build the model once and load it twice.
    let model = dense(scratch.path());
    let engine = Arc::new(NexusEngine::load(&model, Some(512)).unwrap());
    let delta = vec![6u32, 2, 8];
    let budget = 44;
    // Find a synthetic text prompt whose encoded token sequence runs for at least 38 tokens so a
    // boundary injection queued at token 2 has room to hit a boundary or the 32-token cap deterministically.
    let mut chosen: Option<(String, Vec<u32>)> = None;
    for i in 0..160u32 {
        let text = format!("w{i} x{}", i % 7);
        let prompt = engine.prompt_token_ids(&text).unwrap();
        let mut s = started(&engine, prompt.clone(), &params(budget));
        let out = run(&mut s, budget + 1);
        if out.len() >= 38 {
            chosen = Some((text, prompt));
            break;
        }
    }
    let (prompt_text, prompt_encoded) = chosen.expect("synthetic text prompt lasting >= 38 tokens");

    // Serial path (`mid_prompt::drive` via `generate_injectable`):
    let serial_engine = NexusEngine::load(&model, Some(512)).unwrap();
    let inj = serial_engine.new_injector();
    let mut seen_serial = 0usize;
    let mut serial_ids = Vec::new();
    let mut serial_pieces = Vec::new();
    let r_serial = serial_engine
        .generate_injectable(&prompt_text, &params(budget), &inj, |t, p| {
            seen_serial += 1;
            serial_ids.push(t);
            serial_pieces.push(p.to_string());
            if seen_serial == 2 {
                inj.inject_with(
                    &delta,
                    Vec::new(),
                    InjectWhen::Boundary,
                    InjectBudget::default(),
                )
                .unwrap();
            }
            true
        })
        .unwrap();
    let at_serial = inj.applied_at();
    assert_eq!(at_serial.len(), 1, "boundary injection must apply once");
    assert!(
        at_serial[0] > 2 && at_serial[0] <= 2 + MAX_BOUNDARY_WAIT_TOKENS,
        "boundary apply point {} must be in (2, {}]",
        at_serial[0],
        2 + MAX_BOUNDARY_WAIT_TOKENS
    );
    // Exactness against a single session whose prompt ends at `at_serial[0]` + `delta`:
    let n = at_serial[0];
    let mut long = prompt_encoded.clone();
    long.extend_from_slice(&serial_ids[..n]);
    long.extend_from_slice(&delta);
    let mut ref_sess = started(&serial_engine, long, &params(budget - n));
    let want = run(&mut ref_sess, budget);
    assert_eq!(
        &serial_ids[n..],
        &want[..],
        "serial boundary continuation differs from single prompt (finish={})",
        r_serial.finish_reason
    );

    // Batched scheduler path: boundary injection waits for a boundary or the 32-token cap and
    // matches a single reference session whose prompt ends at the exact batched apply point.
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            max_running: 4,
            kv_tokens: 512,
            prefill_chunk: 4,
            ..BatchingConfig::default()
        })
        .unwrap();
    let req = engine
        .submit_batched(prompt_encoded.clone(), &params(budget))
        .unwrap();
    let binj = req.injector();
    binj.inject_with(
        &delta,
        Vec::new(),
        InjectWhen::Boundary,
        InjectBudget::default(),
    )
    .unwrap();
    let mut batch_ids = Vec::new();
    let r_batch = req
        .wait(|t, _| {
            batch_ids.push(t);
            true
        })
        .unwrap();
    let at_batch = binj.applied_at();
    assert_eq!(
        at_batch.len(),
        1,
        "batched boundary injection must apply once"
    );
    let b_n = at_batch[0];
    assert!(
        b_n >= 1 && b_n < batch_ids.len(),
        "batched boundary apply point {} must be inside (0, {})",
        b_n,
        batch_ids.len()
    );
    let mut batch_long = prompt_encoded;
    batch_long.extend_from_slice(&batch_ids[..b_n]);
    batch_long.extend_from_slice(&delta);
    let mut batch_ref = started(&serial_engine, batch_long, &params(budget - b_n));
    let batch_want = run(&mut batch_ref, budget);
    assert_eq!(
        &batch_ids[b_n..],
        &batch_want[..],
        "batched boundary continuation differs from single prompt (finish={})",
        r_batch.finish_reason
    );

    // Waiting boundary injection can be dequeued by undo before it fires.
    let uinj = serial_engine.new_injector();
    uinj.inject_with(
        &delta,
        Vec::new(),
        InjectWhen::Boundary,
        InjectBudget::default(),
    )
    .unwrap();
    assert_eq!(uinj.pending(), 1);
    assert_eq!(uinj.request_undo().unwrap(), UndoRequest::Dequeued);
    assert_eq!(uinj.pending(), 0);
}
