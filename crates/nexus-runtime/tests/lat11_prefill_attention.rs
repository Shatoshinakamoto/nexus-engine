// =============================================================================
// File: crates/nexus-runtime/tests/lat11_prefill_attention.rs
// Purpose: LAT-11 (docs/roadmap/LATENCY-PLAN.md): prefill attention for all prompt items at once must be bit-identical
//          to the token-by-token path. The fixtures are tiny, so this binary lowers the all-items work threshold to
//          0 and asks for 4 matvec threads (both read once per process, so they are set before any engine loads)
//          and checks with the run counter that the all-items path really ran.
// Inputs:  synthetic GGUF fixtures built by `nexus_ollama` into a per-test scratch folder.
// Outputs: none (assertions only).
// Security controls exercised: the batched pass may not diverge from the serial one (ASVS V5: no input-dependent
//   difference between batched and unbatched answers); the recorded cache lengths are checked against the cache
//   before any read (CWE-125) inside the code under test.
// Dependencies: `nexus_runtime`, `nexus_ollama` (fixture builders already used by other tests).
// =============================================================================

use nexus_ollama::{
    build_synthetic_transformer_gguf, build_synthetic_variant_gguf, compile_gguf, CompileOptions,
    QuantPolicy,
};
use nexus_runtime::{BatchToken, InferenceState, NexusEngine};
use std::fs;
use std::path::PathBuf;
use std::sync::Once;

static ENV: Once = Once::new();

/// Sets the process-wide switches before the first engine call (they are read once).
fn setup() {
    ENV.call_once(|| {
        std::env::set_var("NEXUS_PREFILL_ATTN_ITEMS_MIN_WORK", "0");
        std::env::set_var("NEXUS_MATVEC_THREADS", "4");
        std::env::set_var("NEXUS_PARALLEL_ATTENTION", "1");
    });
}

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("lat11_{label}_{}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bits(v: &[f32]) -> Vec<u32> {
    v.iter().map(|x| x.to_bits()).collect()
}

/// Three sessions: a 24-token prompt, a 10-token prompt and one single token, interleaved the way the batching
/// scheduler packs them (each sequence in position order).
fn items() -> Vec<BatchToken> {
    let mut v = Vec::new();
    for pos in 0..24usize {
        v.push(BatchToken {
            state: 0,
            token: 3 + (pos as u32 * 7) % 13,
            pos,
            want_logits: true,
        });
    }
    for pos in 0..10usize {
        v.push(BatchToken {
            state: 1,
            token: 2 + (pos as u32 * 5) % 11,
            pos,
            want_logits: pos % 3 == 0,
        });
    }
    v.push(BatchToken {
        state: 2,
        token: 9,
        pos: 0,
        want_logits: true,
    });
    v
}

/// Reference: each item through `forward_token` in order, with its own state.
fn serial(engine: &NexusEngine, items: &[BatchToken]) -> Vec<Option<Vec<u32>>> {
    let mut states: Vec<InferenceState> = (0..3).map(|_| engine.new_state().unwrap()).collect();
    items
        .iter()
        .map(|it| {
            let l = engine
                .forward_token(it.token, it.pos, &mut states[it.state])
                .unwrap();
            it.want_logits.then(|| bits(&l))
        })
        .collect()
}

/// The batched prefill pass (where LAT-11 runs).
fn batched(engine: &NexusEngine, items: &[BatchToken]) -> Vec<Option<Vec<u32>>> {
    let mut states: Vec<InferenceState> = (0..3).map(|_| engine.new_state().unwrap()).collect();
    let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
    engine
        .forward_batch(&mut refs, items)
        .unwrap()
        .into_iter()
        .map(|o| o.map(|l| bits(&l)))
        .collect()
}

/// Plain Llama-style model and two variants (Gemma 2: sliding window 2 and attention soft-cap; Granite: attention
/// scale), compiled and loaded directly: the all-items path runs and every logit matches bit for bit.
#[test]
fn prefill_attention_for_all_items_is_bit_identical() {
    setup();
    let scratch = Scratch::new("models");
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    let items = items();
    for family in ["plain", "gemma2", "granite"] {
        let src = scratch.0.join(format!("{family}.gguf"));
        if family == "plain" {
            build_synthetic_transformer_gguf(&src).unwrap();
        } else {
            build_synthetic_variant_gguf(&src, family).unwrap();
        }
        let compiled = scratch.0.join(format!("{family}.nexus"));
        compile_gguf(&src, &compiled, &opts).unwrap();
        for (label, path) in [("compiled", &compiled), ("direct", &src)] {
            let engine = NexusEngine::load(path, Some(512)).unwrap();
            assert!(
                engine.batched_forward_supported(),
                "{family} {label}: should batch"
            );
            let want = serial(&engine, &items);
            let before = nexus_runtime::engine::prefill_attn_items_runs();
            let got = batched(&engine, &items);
            assert!(
                nexus_runtime::engine::prefill_attn_items_runs() > before,
                "{family} {label}: the all-items attention path did not run"
            );
            assert_eq!(
                got, want,
                "{family} {label}: logits differ from the token path"
            );
        }
    }
}

/// Arena NX-15 shared-prefix tiles: three sequences continue one cached 40-token prompt (cloned states share the
/// same KV pages, as with the prefix cache) and decode two tokens each in one batch. The tiled path must run and
/// every logit must equal the token path on its own state.
#[test]
fn shared_prefix_tiles_are_bit_identical() {
    setup();
    let scratch = Scratch::new("tiles");
    let src = scratch.0.join("plain.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let engine = NexusEngine::load(&src, Some(512)).unwrap();
    let prompt: Vec<u32> = (0..40u32).map(|i| 3 + (i * 7) % 13).collect();
    let mut base = engine.new_state().unwrap();
    engine.forward_chain(&prompt, 0, &mut base, false).unwrap();
    let decode = |state: usize, step: usize| BatchToken {
        state,
        token: 2 + ((state * 5 + step * 3) as u32 % 11),
        pos: 40 + step,
        want_logits: true,
    };
    // Reference: each continuation on its own clone, token by token.
    let mut want = Vec::new();
    for st in 0..3 {
        let mut s = base.clone();
        for step in 0..2 {
            let it = decode(st, step);
            want.push((
                st,
                step,
                bits(&engine.forward_token(it.token, it.pos, &mut s).unwrap()),
            ));
        }
    }
    // Batched: one item per sequence per step, the three states sharing the prompt pages.
    let mut states: Vec<InferenceState> = (0..3).map(|_| base.clone()).collect();
    let before = nexus_runtime::engine::shared_tile_runs();
    let mut got = Vec::new();
    for step in 0..2 {
        let items: Vec<BatchToken> = (0..3).map(|st| decode(st, step)).collect();
        let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
        let out = engine.forward_batch(&mut refs, &items).unwrap();
        for (st, l) in out.into_iter().enumerate() {
            got.push((st, step, bits(&l.unwrap())));
        }
    }
    assert!(
        nexus_runtime::engine::shared_tile_runs() > before,
        "the shared-prefix tile path did not run"
    );
    got.sort_by_key(|g| (g.0, g.1));
    assert_eq!(got, want, "tiled decode differs from the token path");
}
