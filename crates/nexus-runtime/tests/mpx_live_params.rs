// =============================================================================
// File: crates/nexus-runtime/tests/mpx_live_params.rs
// Purpose: Proves MPX-9 (live parameter update, V12) of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md on a
//          deterministic synthetic model:
//   - a temperature / top-k / logit-bias change sent while the answer is written equals a session that switched
//     the same settings at the same step (session API, serial injectable path, batching scheduler with a tight KV
//     budget that can force recompute preemption and replay);
//   - a session that drafts speculatively and then leaves greedy decoding equals a non-speculative one;
//   - a stop string added mid-answer ends the answer early with the earlier text unchanged;
//   - a logit bias of -100 removes a token from everything sampled after the switch;
//   - an applied update can be undone like an injection (the answer returns to the unchanged run);
//   - out-of-range values, a bad logit bias and an empty update are refused before anything changes.
// Inputs/Outputs: synthetic GGUF compiled into a per-test scratch directory under CARGO_TARGET_TMPDIR (removed on
//                 drop). No network, no real weights.
// Security controls exercised: request-rule validation of live values (CWE-20, NIST SI-10), range-checked logit
//                              bias ids and bounded entry count (CWE-129, CWE-400), all-or-nothing updates.
// Dependencies: `nexus_runtime`, `nexus_ollama` synthetic fixture builders.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::serving::{BatchingConfig, InjectWhen, UndoRequest};
use nexus_runtime::{GenParams, LiveParams, NexusEngine, SpecOptions, MAX_LOGIT_BIAS_ENTRIES};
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
            .join(format!("mpx9_{label}_{}_{id}", std::process::id()));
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

/// The sampled update most tests use: leaves greedy decoding so the continuation really changes.
fn warm() -> LiveParams {
    LiveParams {
        temperature: Some(1.3),
        top_k: Some(0),
        top_p: Some(1.0),
        ..LiveParams::default()
    }
}

fn started<'e>(
    e: &'e NexusEngine,
    prompt: Vec<u32>,
    p: &GenParams,
    spec: SpecOptions,
) -> nexus_runtime::GenSession<'e> {
    let mut s = e.begin_session(prompt, p, spec).unwrap();
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    s
}

/// Steps `s` until at least `k` tokens were emitted (or it ended); returns the emitted tokens.
fn run_to(s: &mut nexus_runtime::GenSession<'_>, got: &mut Vec<u32>, k: usize) {
    while got.len() < k && !s.is_done() {
        s.step(&mut |t: u32, _: &str| {
            got.push(t);
            true
        })
        .unwrap();
    }
}

/// Reference: a plain session that switches to `update` after exactly `k` emitted tokens.
fn switched_at(
    e: &NexusEngine,
    prompt: &[u32],
    budget: usize,
    k: usize,
    update: &LiveParams,
) -> Vec<u32> {
    let mut s = started(e, prompt.to_vec(), &greedy(budget), SpecOptions::off());
    let mut got = Vec::new();
    run_to(&mut s, &mut got, k);
    assert_eq!(got.len(), k, "reference ended before the switch point");
    s.set_live_params(update).unwrap();
    run_to(&mut s, &mut got, usize::MAX);
    got
}

fn plain(e: &NexusEngine, prompt: &[u32], budget: usize) -> Vec<u32> {
    let mut s = started(e, prompt.to_vec(), &greedy(budget), SpecOptions::off());
    let mut got = Vec::new();
    run_to(&mut s, &mut got, usize::MAX);
    got
}

/// Prompts whose greedy answer is at least `min` tokens long.
fn long_prompts(e: &NexusEngine, budget: usize, min: usize, n: usize) -> Vec<Vec<u32>> {
    let mut out = Vec::new();
    for i in 0..200u32 {
        let p = e.prompt_token_ids(&format!("w{i} x{}", i % 7)).unwrap();
        if plain(e, &p, budget).len() >= min {
            out.push(p);
            if out.len() == n {
                break;
            }
        }
    }
    assert!(
        !out.is_empty(),
        "no prompt gave a long enough answer: vacuous test"
    );
    out
}

/// MPX-9 fixture: the session API switch is deterministic, keeps every earlier token and changes the rest.
#[test]
fn switch_keeps_the_prefix_and_is_reproducible() {
    let s = Scratch::new("session");
    let e = engine(s.path());
    let budget = 32;
    let mut changed = 0;
    for prompt in long_prompts(&e, budget, 20, 4) {
        let base = plain(&e, &prompt, budget);
        let a = switched_at(&e, &prompt, budget, 6, &warm());
        let b = switched_at(&e, &prompt, budget, 6, &warm());
        assert_eq!(
            a, b,
            "same switch point and settings must give the same answer"
        );
        assert_eq!(
            a[..6],
            base[..6],
            "tokens before the switch must not change"
        );
        changed += usize::from(a != base);
    }
    assert!(
        changed > 0,
        "the warm update never changed an answer: vacuous test"
    );
}

/// MPX-9 on the serial injectable path: an update sent from the stream callback equals the session-API reference
/// switched at the reported point.
#[test]
fn serial_update_equals_the_reference_at_the_applied_step() {
    let s = Scratch::new("serial");
    let e = engine(s.path());
    let budget = 32;
    let mut compared = 0;
    for i in 0..60u32 {
        // The serial path takes text, so prompts are picked by their text.
        let src = format!("w{i} x{}", i % 7);
        let ids = e.prompt_token_ids(&src).unwrap();
        if plain(&e, &ids, budget).len() < 20 {
            continue;
        }
        compared += 1;
        if compared > 3 {
            break;
        }
        let inj = e.new_injector();
        let mut seen = 0usize;
        let r = e
            .generate_injectable(&src, &greedy(budget), &inj, |_, _| {
                seen += 1;
                if seen == 5 {
                    inj.set_params(warm(), InjectWhen::Now).unwrap();
                }
                true
            })
            .unwrap();
        let at = inj.applied_at();
        assert_eq!(at.len(), 1, "the update must be applied once");
        let want = switched_at(&e, &ids, budget, at[0], &warm());
        assert_eq!(
            r.token_ids, want,
            "serial live update differs (prompt {src:?})"
        );
    }
    assert!(
        compared > 0,
        "no prompt gave a long enough answer: vacuous test"
    );
}

/// MPX-9 on the batching scheduler: several requests switch settings mid-answer under a tight KV budget (recompute
/// preemption replays the update at the same point); each equals its session-API reference.
#[test]
fn batched_updates_match_the_reference_under_preemption() {
    let s = Scratch::new("batched");
    let e = Arc::new(engine(s.path()));
    let budget = 32;
    let prompts = long_prompts(&e, budget, 20, 6);
    let bias = LiveParams {
        logit_bias: Some(vec![(3, -100.0), (5, 2.5)]),
        ..warm()
    };
    e.enable_batching(BatchingConfig {
        enabled: true,
        kv_tokens: 160,
        max_running: 6,
        prefill_chunk: 4,
        ..BatchingConfig::default()
    })
    .unwrap();
    let workers: Vec<_> = prompts
        .iter()
        .cloned()
        .map(|prompt| {
            let e = Arc::clone(&e);
            let bias = bias.clone();
            std::thread::spawn(move || {
                let req = e.submit_batched(prompt, &greedy(budget)).unwrap();
                let inj = req.injector();
                let mut seen = 0usize;
                let r = req
                    .wait(|_, _| {
                        seen += 1;
                        if seen == 4 {
                            inj.set_params(bias.clone(), InjectWhen::Now).unwrap();
                        }
                        true
                    })
                    .unwrap();
                (r.token_ids, inj.applied_at())
            })
        })
        .collect();
    let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    let st = e.batching_stats().unwrap();
    eprintln!("stats {}", st.snapshot());
    // The references run with batching still on, but through the session API (not the scheduler).
    for (prompt, (got, at)) in prompts.iter().zip(results) {
        assert_eq!(at.len(), 1);
        let want = switched_at(&e, prompt, budget, at[0], &bias);
        assert_eq!(got, want, "batched live update differs (prompt {prompt:?})");
    }
}

/// Drafts are exact only for greedy decoding: a drafting session that leaves greedy decoding stops drafting and
/// equals a session that never drafted.
#[test]
fn drafting_session_leaving_greedy_equals_a_plain_one() {
    let s = Scratch::new("spec");
    let e = engine(s.path());
    let budget = 32;
    for prompt in long_prompts(&e, budget, 20, 3) {
        let mut spec = SpecOptions::off();
        spec.enabled = true;
        let mut d = started(&e, prompt.clone(), &greedy(budget), spec);
        let mut got = Vec::new();
        run_to(&mut d, &mut got, 5);
        let k = got.len();
        let update = LiveParams {
            logit_bias: Some(vec![(7, -100.0)]),
            ..warm()
        };
        d.set_live_params(&update).unwrap();
        run_to(&mut d, &mut got, usize::MAX);
        assert_eq!(got, switched_at(&e, &prompt, budget, k, &update));
    }
}

/// A stop string added mid-answer ends the answer at its first match after the switch; earlier text is unchanged.
#[test]
fn stop_string_added_mid_answer_ends_it_early() {
    let s = Scratch::new("stop");
    let e = engine(s.path());
    let budget = 32;
    let mut checked = 0;
    for prompt in long_prompts(&e, budget, 24, 6) {
        let base = plain(&e, &prompt, budget);
        // A stop string: the text of a token well after the switch point that is not blank.
        let Some(stop) = base[12..]
            .iter()
            .map(|&t| e.tokenizer().decode(&[t], true))
            .find(|p| p.trim().len() >= 2)
        else {
            continue;
        };
        let mut sess = started(&e, prompt.clone(), &greedy(budget), SpecOptions::off());
        let mut text = String::new();
        let mut n = 0usize;
        while n < 6 && !sess.is_done() {
            sess.step(&mut |_, p: &str| {
                text.push_str(p);
                n += 1;
                true
            })
            .unwrap();
        }
        sess.set_live_params(&LiveParams {
            stop_sequences: Some(vec![stop.clone()]),
            ..LiveParams::default()
        })
        .unwrap();
        while !sess.is_done() {
            sess.step(&mut |_, p: &str| {
                text.push_str(p);
                true
            })
            .unwrap();
        }
        // The unchanged answer as a stream sees it.
        let mut full = String::new();
        let mut p0 = started(&e, prompt.clone(), &greedy(budget), SpecOptions::off());
        while !p0.is_done() {
            p0.step(&mut |_, p: &str| {
                full.push_str(p);
                true
            })
            .unwrap();
        }
        assert!(
            full.starts_with(&text),
            "text before the stop must be the unchanged answer"
        );
        assert!(
            text.len() < full.len(),
            "the stop string must end the answer early"
        );
        checked += 1;
    }
    assert!(checked > 0, "no usable stop string: vacuous test");
}

/// A -100 logit bias removes a token from everything sampled after the switch.
#[test]
fn negative_bias_bans_a_token_after_the_switch() {
    let s = Scratch::new("ban");
    let e = engine(s.path());
    let budget = 32;
    for prompt in long_prompts(&e, budget, 20, 4) {
        let base = plain(&e, &prompt, budget);
        let banned = base[6];
        let update = LiveParams {
            logit_bias: Some(vec![(banned, -100.0)]),
            ..LiveParams::default()
        };
        let got = switched_at(&e, &prompt, budget, 6, &update);
        assert_eq!(got[..6], base[..6]);
        assert!(
            !got[6..].contains(&banned),
            "banned token {banned} sampled after the switch"
        );
    }
}

/// An applied update is undone like an injection: the answer returns to the unchanged run.
#[test]
fn applied_update_can_be_undone() {
    let s = Scratch::new("undo");
    let e = engine(s.path());
    let budget = 32;
    let src = "w1 x1";
    let ids = e.prompt_token_ids(src).unwrap();
    let base = plain(&e, &ids, budget);
    assert!(base.len() >= 12, "answer too short for the undo check");
    let inj = e.new_injector();
    let mut seen = 0usize;
    let r = e
        .generate_injectable(src, &greedy(budget), &inj, |_, _| {
            seen += 1;
            if seen == 3 {
                inj.set_params(warm(), InjectWhen::Now).unwrap();
            }
            if seen == 7 {
                assert_eq!(inj.request_undo().unwrap(), UndoRequest::Scheduled);
            }
            true
        })
        .unwrap();
    assert_eq!(inj.undone_at().len(), 1, "the update must have been undone");
    assert_eq!(
        r.token_ids, base,
        "after the undo the answer must equal the unchanged run"
    );
}

/// Bad updates are refused before anything changes (session and injector).
#[test]
fn bad_updates_are_refused_and_change_nothing() {
    let s = Scratch::new("refuse");
    let e = engine(s.path());
    let vocab = e.manifest().architecture.vocab_size as u32;
    let prompt = e.prompt_token_ids("w1 x1").unwrap();
    let mut sess = started(&e, prompt.clone(), &greedy(16), SpecOptions::off());
    let bad = [
        LiveParams::default(),
        LiveParams {
            temperature: Some(-1.0),
            ..LiveParams::default()
        },
        LiveParams {
            temperature: Some(f32::NAN),
            ..LiveParams::default()
        },
        LiveParams {
            top_p: Some(0.0),
            ..LiveParams::default()
        },
        LiveParams {
            repetition_penalty: Some(0.0),
            ..LiveParams::default()
        },
        LiveParams {
            logit_bias: Some(vec![(vocab, 1.0)]),
            ..LiveParams::default()
        },
        LiveParams {
            logit_bias: Some(vec![(1, 1.0), (1, 2.0)]),
            ..LiveParams::default()
        },
        LiveParams {
            logit_bias: Some(vec![(1, 100.5)]),
            ..LiveParams::default()
        },
        LiveParams {
            logit_bias: Some(vec![(1, f32::INFINITY)]),
            ..LiveParams::default()
        },
        LiveParams {
            logit_bias: Some(
                (0..=MAX_LOGIT_BIAS_ENTRIES as u32)
                    .map(|i| (i % vocab, 0.0))
                    .collect(),
            ),
            ..LiveParams::default()
        },
        // A valid temperature next to a bad bias: all or nothing.
        LiveParams {
            temperature: Some(0.7),
            logit_bias: Some(vec![(vocab + 5, 1.0)]),
            ..LiveParams::default()
        },
        LiveParams {
            stop_sequences: Some(vec![String::new()]),
            ..LiveParams::default()
        },
        LiveParams {
            stop_sequences: Some(vec!["x".repeat(10_000)]),
            ..LiveParams::default()
        },
    ];
    let inj = e.new_injector();
    for b in &bad {
        assert!(sess.set_live_params(b).is_err(), "session accepted {b:?}");
        assert!(
            inj.set_params(b.clone(), InjectWhen::Now).is_err(),
            "injector accepted {b:?}"
        );
    }
    assert_eq!(
        sess.live_params().1,
        0,
        "a refused update must change nothing"
    );
    assert_eq!(sess.live_params().0, &greedy(16));
    assert!(
        inj.set_params(warm(), InjectWhen::AfterAnswer).is_err(),
        "after_answer must be refused"
    );
    // After the refusals the session still equals the plain run.
    let mut got = Vec::new();
    run_to(&mut sess, &mut got, usize::MAX);
    assert_eq!(got, plain(&e, &prompt, 16));
}
