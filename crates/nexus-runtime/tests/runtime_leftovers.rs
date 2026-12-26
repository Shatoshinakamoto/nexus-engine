// =============================================================================
// File: crates/nexus-runtime/tests/runtime_leftovers.rs
// @security CWE-125, CWE-345, CWE-400, CWE-664; NIST SI-10; OWASP ASVS V5: see "Security" below.
// Purpose: Whole-engine tests of the runtime rows closed on 2026-12-26: shared-prefix decode for a few sessions
//          (RTM-10), KV page selection (SWP-R6), width drafts (RCR-9), several answers from one prompt (RTM-13) and
//          prompt snapshots for growing prompts on recurrent and hybrid models (SWP-R5).
// Inputs/Outputs: deterministic synthetic models built by `nexus_ollama` into a scratch folder that is removed on
//          drop. No network and no real weights. Quality and speed on real models are measured by the lab example.
// Security: a faster path may not change an exact answer (CWE-345); no draft setting leaks into a normal pass
//          (CWE-664); the number of answers is capped (CWE-400).
// Dependencies: `nexus_runtime`, `nexus_ollama` (fixture builders already used by other tests).
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_qwen35_gguf, build_synthetic_transformer_gguf,
};
use nexus_runtime::engine::{SpecOptions, WidthDraftOptions};
use nexus_runtime::superposed_drafts::{run_alternatives, MAX_SUPERPOSED_K};
use nexus_runtime::{BatchToken, GenParams, InferenceState, NexusEngine};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, Once};

/// Run counters are process-wide, so the tests of this file run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static ENV: Once = Once::new();

fn setup() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    // Read once per process, before any engine loads.
    ENV.call_once(|| {
        std::env::set_var("NEXUS_MATVEC_THREADS", "4");
        std::env::set_var("NEXUS_PARALLEL_ATTENTION", "1");
    });
    g
}

/// Scratch folder, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("leftovers_{label}_{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn plain(&self) -> NexusEngine {
        let src = self.0.join("plain.gguf");
        build_synthetic_transformer_gguf(&src).unwrap();
        widen_context(&src, 8192);
        NexusEngine::load(&src, Some(512)).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Raises the fixture's `*.context_length` from 512 (RoPE positions are computed, so the weights do not change).
fn widen_context(gguf: &std::path::Path, ctx: u32) {
    let mut b = std::fs::read(gguf).unwrap();
    // GGUF entry: key bytes, value type (u32 = 4), value.
    let mut entry = b"context_length".to_vec();
    entry.extend(4u32.to_le_bytes());
    entry.extend(512u32.to_le_bytes());
    let at = b
        .windows(entry.len())
        .position(|w| w == entry)
        .expect("context_length of the fixture");
    let end = at + entry.len();
    b[end - 4..end].copy_from_slice(&ctx.to_le_bytes());
    std::fs::write(gguf, b).unwrap();
}

fn bits(v: &[f32]) -> Vec<u32> {
    v.iter().map(|x| x.to_bits()).collect()
}

fn prompt(n: usize) -> Vec<u32> {
    (0..n as u32).map(|i| 3 + (i * 7 + i / 5) % 23).collect()
}

fn params(max_tokens: usize, temperature: f32, seed: u64) -> GenParams {
    GenParams {
        max_tokens,
        temperature,
        seed,
        ..GenParams::default()
    }
}

/// RTM-10: with the default work threshold, two sessions on a long shared prompt decode through the shared tiles, and
/// their logits are those of the token path.
#[test]
fn few_sessions_on_a_long_shared_prompt_use_the_tiles() {
    let _g = setup();
    let scratch = Scratch::new("tiles");
    let engine = scratch.plain();
    let ids = prompt(4096);
    let mut base = engine.new_state().unwrap();
    engine.forward_chain(&ids, 0, &mut base, false).unwrap();
    let item = |state: usize| BatchToken {
        state,
        token: 5 + state as u32,
        pos: ids.len(),
        want_logits: true,
    };
    let want: Vec<_> = (0..2)
        .map(|s| {
            let it = item(s);
            bits(
                &engine
                    .forward_token(it.token, it.pos, &mut base.clone())
                    .unwrap(),
            )
        })
        .collect();
    let mut states: Vec<InferenceState> = (0..2).map(|_| base.clone()).collect();
    let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
    let before = nexus_runtime::engine::shared_tile_runs();
    let got = engine
        .forward_batch(&mut refs, &[item(0), item(1)])
        .unwrap();
    assert!(nexus_runtime::engine::shared_tile_runs() > before);
    let got: Vec<_> = got.into_iter().map(|l| bits(&l.unwrap())).collect();
    assert_eq!(got, want);
}

/// SWP-R6: off is exact, on changes only long decode steps, and the bounds follow a rewind: decoding after a rewind
/// and new tokens equals decoding from a fresh state that read the same tokens.
#[test]
fn page_selection_is_opt_in_and_survives_a_rewind() {
    let _g = setup();
    let scratch = Scratch::new("pages");
    let engine = scratch.plain();
    assert_eq!(engine.kv_page_select(), 0, "off by default");
    let ids = prompt(1024);
    let mut base = engine.new_state().unwrap();
    engine.forward_chain(&ids, 0, &mut base, false).unwrap();
    let step = |st: &InferenceState, tok: u32| {
        bits(&engine.forward_token(tok, 1024, &mut st.clone()).unwrap())
    };
    let exact = step(&base, 9);
    engine.set_kv_page_select(25);
    let picked = step(&base, 9);
    assert_ne!(picked, exact, "a quarter of the pages is another sum");
    engine.set_kv_page_select(3);
    assert_eq!(engine.kv_page_select(), 0, "out of range turns it off");
    assert_eq!(step(&base, 9), exact);

    // Short contexts are never cut.
    let mut short = engine.new_state().unwrap();
    engine
        .forward_chain(&ids[..200], 0, &mut short, false)
        .unwrap();
    let a = bits(&engine.forward_token(9, 200, &mut short.clone()).unwrap());
    engine.set_kv_page_select(25);
    let b = bits(&engine.forward_token(9, 200, &mut short.clone()).unwrap());
    assert_eq!(a, b);

    // Rewind inside a page that already has bounds, write other tokens there, and compare with a fresh session.
    let p = params(12, 0.0, 1);
    let mut other = ids[..1000].to_vec();
    other.extend((0..24).map(|i| 30 + i % 5));
    let finish = |mut s: nexus_runtime::engine::GenSession<'_>| {
        while !s.prefill(usize::MAX).unwrap() {}
        let mut quiet = |_: u32, _: &str| true;
        while !s.is_done() {
            s.step(&mut quiet).unwrap();
        }
        s.finish(&mut quiet).token_ids
    };
    let mut rewound = engine.begin_session(ids, &p, SpecOptions::off()).unwrap();
    while !rewound.prefill(usize::MAX).unwrap() {}
    let mut quiet = |_: u32, _: &str| true;
    for _ in 0..4 {
        rewound.step(&mut quiet).unwrap();
    }
    assert!(
        rewound.rewind(other.clone()).unwrap() > 0,
        "nothing was kept"
    );
    let fresh = engine.begin_session(other, &p, SpecOptions::off()).unwrap();
    assert_eq!(finish(rewound), finish(fresh));
    engine.set_kv_page_select(0);
}

/// RCR-9: every mix of heads, neurons and pages gives the plain greedy answer, drafts really run, and the next plain
/// answer is unchanged.
#[test]
fn width_drafts_never_change_the_answer() {
    let _g = setup();
    let scratch = Scratch::new("width");
    let engine = scratch.plain();
    for len in [40usize, 700] {
        let p = params(48, 0.0, 1);
        let run = |spec: SpecOptions| {
            let mut s = engine.begin_session(prompt(len), &p, spec).unwrap();
            while !s.prefill(usize::MAX).unwrap() {}
            let mut quiet = |_: u32, _: &str| true;
            while !s.is_done() {
                s.step(&mut quiet).unwrap();
            }
            s.finish(&mut quiet)
        };
        let want = run(SpecOptions::off()).token_ids;
        for (heads, ffn, page_percent) in [(0.5, 1.0, 0), (1.0, 0.25, 25), (0.5, 0.25, 25)] {
            let w = WidthDraftOptions {
                heads,
                ffn,
                page_percent,
            };
            let r = run(SpecOptions::width_draft(w, 4));
            assert_eq!(
                r.token_ids, want,
                "heads {heads} ffn {ffn} pages {page_percent}"
            );
            assert!(r.speculative.proposed > 0, "no drafts were made");
        }
        assert_eq!(run(SpecOptions::off()).token_ids, want);
    }
}

/// RCR-9 and SWP-R6 the way a person turns them on: the program itself, started with the environment switches.
#[test]
fn the_program_takes_the_width_and_page_switches() {
    let _g = setup();
    let scratch = Scratch::new("switches");
    let src = scratch.0.join("plain.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    widen_context(&src, 8192);
    let run = |vars: &[(&str, &str)]| -> serde_json::Value {
        // SECURITY: argument list, no shell (CWE-78).
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
            .args(["run", "--json", "--max-tokens", "24", "--prompt"])
            .arg("a b c d e f g h ".repeat(60))
            .arg(&src)
            .envs(vars.iter().copied())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let plain = run(&[]);
    assert!(plain["prompt_tokens"].as_u64().unwrap() >= 200);
    let width = run(&[("NEXUS_SPECULATIVE", "width")]);
    assert_eq!(width["token_ids"], plain["token_ids"]);
    assert!(width["speculative"]["proposed"].as_u64().unwrap() > 0);
    // Out of range means off, so the answer is the plain one.
    let off = run(&[("NEXUS_KV_PAGE_SELECT", "3")]);
    assert_eq!(off["token_ids"], plain["token_ids"]);
    let quarter = run(&[("NEXUS_KV_PAGE_SELECT", "25")]);
    assert_eq!(quarter["generated_tokens"], plain["generated_tokens"]);
}

/// RTM-13: every alternative equals a request of its own with that seed, on a batched and on a recurrent model.
#[test]
fn alternatives_equal_their_own_requests() {
    let _g = setup();
    let scratch = Scratch::new("alts");
    let hybrid_dir = scratch.0.join("hybrid");
    build_synthetic_hybrid_safetensors(&hybrid_dir).unwrap();
    let hybrid = NexusEngine::load(&hybrid_dir, Some(512)).unwrap();
    for (label, engine) in [("plain", scratch.plain()), ("hybrid", hybrid)] {
        let ids = prompt(60);
        let seeds = [1u64, 2, 3, 4];
        let p = params(20, 1.2, 99);
        let a = run_alternatives(&engine, ids.clone(), &p, &seeds).unwrap();
        assert_eq!(a.batched, engine.batched_forward_supported(), "{label}");
        for (r, &seed) in a.results.iter().zip(&seeds) {
            let mut s = engine
                .begin_session(ids.clone(), &params(20, 1.2, seed), SpecOptions::off())
                .unwrap();
            while !s.prefill(usize::MAX).unwrap() {}
            let mut quiet = |_: u32, _: &str| true;
            while !s.is_done() {
                s.step(&mut quiet).unwrap();
            }
            assert_eq!(
                r.token_ids,
                s.finish(&mut quiet).token_ids,
                "{label} seed {seed}"
            );
        }
        assert!(
            a.results
                .iter()
                .any(|r| r.token_ids != a.results[0].token_ids),
            "{label}: the seeds should differ"
        );
        assert!(run_alternatives(&engine, ids.clone(), &p, &[]).is_err());
        assert!(run_alternatives(&engine, ids, &p, &[0; MAX_SUPERPOSED_K + 1]).is_err());
    }
}

/// SWP-R5: a growing prompt continued from its snapshot gives the answer of a full read, for a recurrent, a hybrid, a
/// gated DeltaNet and an attention model, and only the new tokens are read.
#[test]
fn a_growing_prompt_continues_from_its_snapshot() {
    let _g = setup();
    let scratch = Scratch::new("snap");
    let mamba = scratch.0.join("mamba");
    build_synthetic_mamba_safetensors(&mamba).unwrap();
    let hybrid = scratch.0.join("hybrid");
    build_synthetic_hybrid_safetensors(&hybrid).unwrap();
    let delta = scratch.0.join("delta.gguf");
    build_synthetic_qwen35_gguf(&delta, false, true).unwrap();
    let load = |p: &PathBuf| NexusEngine::load(p, Some(512)).unwrap();
    for (label, engine) in [
        ("mamba", load(&mamba)),
        ("hybrid", load(&hybrid)),
        ("delta", load(&delta)),
        ("plain", scratch.plain()),
    ] {
        let p = params(8, 0.0, 1);
        let text = prompt(150);
        let mut kept = 0;
        for stable in [50usize, 90, 140] {
            let mut ids = text[..stable].to_vec();
            ids.extend([40, 41, 42]);
            let r = engine
                .generate_with_snapshot(ids.clone(), stable, &p)
                .unwrap();
            assert_eq!(r.cached_prompt_tokens, kept, "{label} at {stable}");
            kept = stable;
            let mut s = engine.begin_session(ids, &p, SpecOptions::off()).unwrap();
            while !s.prefill(usize::MAX).unwrap() {}
            let mut quiet = |_: u32, _: &str| true;
            while !s.is_done() {
                s.step(&mut quiet).unwrap();
            }
            assert_eq!(
                r.token_ids,
                s.finish(&mut quiet).token_ids,
                "{label} at {stable}"
            );
        }
        // Another text never gets the kept state.
        let mut other = text[..150].to_vec();
        other[10] = 45;
        let r = engine.generate_with_snapshot(other, 140, &p).unwrap();
        assert_eq!(r.cached_prompt_tokens, 0, "{label}");
    }
}
