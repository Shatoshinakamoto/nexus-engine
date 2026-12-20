// =============================================================================
// File: crates/nexus-runtime/tests/mpx_compact.rs
// Purpose: Proves MPX-13 (context compaction, V13) of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md on a deterministic
//          synthetic model (512-token window):
//   - with compaction on, an answer runs past the context window up to its `max_tokens`, with labelled compaction
//     events; without it the same answer ends at the window ("length");
//   - the text before the first compaction equals the uncompacted run, and after a compaction the session equals a
//     fresh session started on the compacted context (head + marker + tail): the continuation is exact given the
//     (lossy) compacted context;
//   - the serial injectable path and the batching scheduler (tight KV budget, preemption) give the same tokens and
//     compaction points as the session API;
//   - compaction is off unless asked for, and bad sizes are refused.
// Inputs/Outputs: synthetic GGUF compiled into a per-test scratch directory under CARGO_TARGET_TMPDIR (removed on
//                 drop). No network, no real weights.
// Security controls exercised: bounded sizes and compaction count (CWE-20, CWE-400); fixed marker text (CWE-74).
// Dependencies: `nexus_runtime`, `nexus_ollama` synthetic fixture builders.
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::serving::{BatchingConfig, InjectWhen};
use nexus_runtime::{GenParams, LiveParams, NexusEngine, SpecOptions};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("mpx13_{label}_{}_{id}", std::process::id()));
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

const BUDGET: usize = 600;
const HEAD: usize = 16;
const TAIL: usize = 64;

fn greedy() -> GenParams {
    GenParams {
        max_tokens: BUDGET,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

/// Bans the model's stop tokens so the synthetic answer runs to its budget.
fn no_stop(e: &NexusEngine) -> LiveParams {
    let vocab = e.manifest().architecture.vocab_size as u32;
    let bias: Vec<(u32, f32)> = (0..vocab)
        .filter(|&t| e.tokenizer().is_stop_token(t))
        .map(|t| (t, -100.0))
        .collect();
    assert!(!bias.is_empty() && bias.len() <= 300);
    LiveParams {
        logit_bias: Some(bias),
        ..LiveParams::default()
    }
}

/// A prompt of about 400 tokens (the window is 512).
fn long_prompt(e: &NexusEngine) -> Vec<u32> {
    let mut text = String::new();
    let mut i = 0u32;
    loop {
        text.push_str(&format!("w{} x{} ", i % 37, i % 11));
        let ids = e.prompt_token_ids(&text).unwrap();
        if ids.len() >= 400 {
            return ids;
        }
        i += 1;
    }
}

/// Session API run; returns (tokens, compaction points as emitted counts, the compacted prompt of the first
/// compaction and the tokens emitted between the first and second compaction).
fn run_session(
    e: &NexusEngine,
    prompt: &[u32],
    compact: bool,
) -> (Vec<u32>, Vec<usize>, Option<(Vec<u32>, Vec<u32>)>) {
    let mut s = e
        .begin_session(prompt.to_vec(), &greedy(), SpecOptions::off())
        .unwrap();
    s.set_live_params(&no_stop(e)).unwrap();
    if compact {
        s.set_compaction(HEAD, TAIL).unwrap();
    }
    let mut got = Vec::new();
    let mut points = Vec::new();
    let mut first: Option<(Vec<u32>, usize)> = None;
    loop {
        while s.needs_prefill() {
            s.prefill(64).unwrap();
        }
        if s.is_done() {
            break;
        }
        if s.wants_compaction() {
            let r = s.compact().unwrap();
            assert!(r.dropped > 0 && r.kept == HEAD + TAIL, "{r:?}");
            points.push(got.len());
            if first.is_none() {
                first = Some((s.prompt_ids().to_vec(), got.len()));
            }
            continue;
        }
        s.step(&mut |t: u32, _: &str| {
            got.push(t);
            true
        })
        .unwrap();
    }
    let segment = first.map(|(p, at)| {
        let end = points.get(1).copied().unwrap_or(got.len());
        (p, got[at..end].to_vec())
    });
    (got, points, segment)
}

#[test]
fn compaction_runs_past_the_window_and_continues_exactly() {
    let s = Scratch::new("session");
    let e = engine(&s.0);
    let prompt = long_prompt(&e);
    let (plain, none, _) = run_session(&e, &prompt, false);
    assert!(none.is_empty());
    assert!(
        plain.len() < BUDGET,
        "without compaction the window ends the answer ({} tokens)",
        plain.len()
    );
    let (got, points, segment) = run_session(&e, &prompt, true);
    eprintln!(
        "prompt {} plain {} compacted {} at {points:?}",
        prompt.len(),
        plain.len(),
        got.len()
    );
    assert_eq!(
        got.len(),
        BUDGET,
        "compaction lets the answer reach max_tokens"
    );
    assert!(!points.is_empty());
    assert_eq!(
        got[..points[0]],
        plain[..points[0]],
        "before the first compaction the runs are the same"
    );
    // After a compaction the answer equals a fresh session on the compacted context.
    let (compacted, seg) = segment.unwrap();
    let marker = e
        .tokenizer()
        .decode(&compacted[HEAD..compacted.len() - TAIL], false);
    assert!(
        marker.contains("earlier tokens were left out"),
        "labelled marker: {marker:?}"
    );
    let mut f = e
        .begin_session(
            compacted,
            &GenParams {
                max_tokens: seg.len(),
                ..greedy()
            },
            SpecOptions::off(),
        )
        .unwrap();
    f.set_live_params(&no_stop(&e)).unwrap();
    let mut fresh = Vec::new();
    while f.needs_prefill() {
        f.prefill(64).unwrap();
    }
    while !f.is_done() {
        f.step(&mut |t: u32, _: &str| {
            fresh.push(t);
            true
        })
        .unwrap();
    }
    assert_eq!(
        fresh, seg,
        "continuation differs from a fresh run on the compacted context"
    );
}

#[test]
fn serial_and_batched_paths_match_the_session_api() {
    let s = Scratch::new("paths");
    let e = Arc::new(engine(&s.0));
    let prompt = long_prompt(&e);
    let (want, points, _) = run_session(&e, &prompt, true);
    let run = move |e: &NexusEngine, prompt: Vec<u32>| {
        let inj = e.new_injector();
        inj.set_compaction(HEAD, TAIL).unwrap();
        inj.set_params(no_stop(e), InjectWhen::Now).unwrap();
        let mut streamed = Vec::new();
        let r = e
            .generate_ids_injectable(prompt, &greedy(), &inj, |t, _| {
                streamed.push(t);
                true
            })
            .unwrap();
        // The streamed tokens are the whole answer too (nothing lost or repeated across compaction and preemption).
        assert_eq!(
            streamed, r.token_ids,
            "streamed tokens differ from the result"
        );
        let at: Vec<usize> = inj.compactions().iter().map(|(n, _)| *n).collect();
        (r.token_ids, at)
    };
    let (serial, at) = run(&e, prompt.clone());
    assert_eq!(serial, want, "serial path differs");
    assert_eq!(at, points);
    e.enable_batching(BatchingConfig {
        enabled: true,
        kv_tokens: 800,
        max_running: 3,
        prefill_chunk: 16,
        ..BatchingConfig::default()
    })
    .unwrap();
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let e = Arc::clone(&e);
            let prompt = prompt.clone();
            std::thread::spawn(move || run(&e, prompt))
        })
        .collect();
    for w in workers {
        let (got, at) = w.join().unwrap();
        assert_eq!(got, want, "batched path differs");
        assert_eq!(at, points);
    }
    eprintln!("stats {}", e.batching_stats().unwrap().snapshot());
}

#[test]
fn off_by_default_and_bad_sizes_refused() {
    let s = Scratch::new("refuse");
    let e = engine(&s.0);
    let inj = e.new_injector();
    assert!(inj.set_compaction(0, 8).is_err(), "tail too small");
    let mut sess = e
        .begin_session(vec![1, 2, 3], &greedy(), SpecOptions::off())
        .unwrap();
    assert!(
        sess.set_compaction(200, 200).is_err(),
        "more than half the window"
    );
    assert!(!sess.wants_compaction());
    assert!(sess.compact().is_err(), "off unless asked");
}
