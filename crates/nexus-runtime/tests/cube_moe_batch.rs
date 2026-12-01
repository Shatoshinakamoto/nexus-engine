// =============================================================================
// File: crates/nexus-runtime/tests/cube_moe_batch.rs
// Purpose: Proves task RCR-3 (part 1) of the Rubik's Cube runtime: sparse MoE models run through the batched
//          forward pass (expert-major: each selected expert's weights are read once for every item routed to it)
//          and give bit-identical logits and identical per-session counters to the token-by-token path, with and
//          without the Neuro-Synaptic gate, for compiled and directly loaded MoE models.
// Inputs/Outputs: Deterministic synthetic MoE models (safetensors and packed-expert GGUF) built by `nexus_ollama`
//                 into a per-test scratch directory under CARGO_TARGET_TMPDIR (removed on drop). No network, no
//                 real weights.
// Security controls exercised: the batched path keeps the existing batch validation (unknown state, token and
//   position range, CWE-20 / CWE-125) for MoE models.
// Dependencies: `nexus_runtime`, `nexus_ollama` (synthetic fixture builders already used by other tests).
// =============================================================================

use nexus_ollama::{
    build_synthetic_moe_safetensors, build_synthetic_packed_moe_gguf,
    build_synthetic_transformer_gguf, build_synthetic_variant_gguf, compile_gguf,
    compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::neuro_gate::ActivationGate;
use nexus_runtime::{BatchToken, InferenceState, NexusEngine};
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
            .join(format!("moe_batch_{label}_{}_{id}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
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

/// Compiled and directly loaded MoE engines.
fn engines(dir: &Path) -> Vec<(&'static str, NexusEngine)> {
    let st = dir.join("moe_st");
    build_synthetic_moe_safetensors(&st).unwrap();
    let st_nexus = dir.join("moe_st.nexus");
    compile_safetensors(&st, &st_nexus, &opts()).unwrap();
    let gg = dir.join("packed.gguf");
    build_synthetic_packed_moe_gguf(&gg).unwrap();
    let gg_nexus = dir.join("packed.nexus");
    compile_gguf(&gg, &gg_nexus, &opts()).unwrap();
    vec![
        ("moe-st", NexusEngine::load(&st_nexus, Some(512)).unwrap()),
        (
            "moe-packed-gguf",
            NexusEngine::load(&gg_nexus, Some(512)).unwrap(),
        ),
        ("moe-st-direct", NexusEngine::load(&st, Some(512)).unwrap()),
    ]
}

fn bits(v: &[f32]) -> Vec<u32> {
    v.iter().map(|x| x.to_bits()).collect()
}

/// Four sessions at different positions: two prefill chunks and two single decode tokens, so experts are shared
/// by some items and not by others.
fn items() -> Vec<BatchToken> {
    let mut v = Vec::new();
    for (pos, tok) in [5u32, 11, 2, 7].into_iter().enumerate() {
        v.push(BatchToken {
            state: 0,
            token: tok,
            pos,
            want_logits: true,
        });
    }
    for (pos, tok) in [9u32, 1, 14].into_iter().enumerate() {
        v.push(BatchToken {
            state: 1,
            token: tok,
            pos,
            want_logits: pos == 2,
        });
    }
    v.push(BatchToken {
        state: 2,
        token: 3,
        pos: 0,
        want_logits: true,
    });
    v.push(BatchToken {
        state: 3,
        token: 12,
        pos: 0,
        want_logits: true,
    });
    v
}

/// Reference: each item through `forward_token` in order, with its own state.
fn serial(
    engine: &NexusEngine,
    items: &[BatchToken],
) -> (Vec<Option<Vec<u32>>>, Vec<(u64, u64, u64)>) {
    let mut states: Vec<InferenceState> = (0..4).map(|_| engine.new_state().unwrap()).collect();
    let out = items
        .iter()
        .map(|it| {
            let l = engine
                .forward_token(it.token, it.pos, &mut states[it.state])
                .unwrap();
            it.want_logits.then(|| bits(&l))
        })
        .collect();
    // The batched pass skips the LM head for items without `want_logits` (one matvec each); every other
    // projection, router and expert must be counted exactly as on the token path.
    let mut c = counters(&states);
    for it in items.iter().filter(|it| !it.want_logits) {
        c[it.state].0 -= 1;
    }
    (out, c)
}

fn counters(states: &[InferenceState]) -> Vec<(u64, u64, u64)> {
    states
        .iter()
        .map(|s| (s.cpu_matvecs, s.experts_evaluated, s.experts_skipped))
        .collect()
}

fn batched(
    engine: &NexusEngine,
    items: &[BatchToken],
) -> (Vec<Option<Vec<u32>>>, Vec<(u64, u64, u64)>) {
    let mut states: Vec<InferenceState> = (0..4).map(|_| engine.new_state().unwrap()).collect();
    let out = {
        let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
        engine.forward_batch(&mut refs, items).unwrap()
    };
    (
        out.into_iter().map(|o| o.map(|l| bits(&l))).collect(),
        counters(&states),
    )
}

/// RCR-3: MoE models take the batched path and match the token-by-token path bit for bit, counters included.
#[test]
fn moe_models_batch_bit_identically() {
    let scratch = Scratch::new("ident");
    let items = items();
    for (label, engine) in engines(&scratch.0) {
        assert!(
            engine.batched_forward_supported(),
            "{label}: MoE should batch"
        );
        let (want, want_c) = serial(&engine, &items);
        let (got, got_c) = batched(&engine, &items);
        assert_eq!(got, want, "{label}: logits");
        assert_eq!(got_c, want_c, "{label}: counters");
        assert!(
            want_c.iter().all(|c| c.1 > 0),
            "{label}: experts were evaluated"
        );
    }
}

/// With the activation gate or the adaptive expert count on, the batched path still equals the token path.
#[test]
fn gated_moe_batches_match_token_path() {
    let scratch = Scratch::new("gated");
    let items = items();
    for (label, engine) in engines(&scratch.0) {
        for setting in ["sffn=0.5", "sdown=0.5"] {
            engine.set_activation_gate(ActivationGate {
                mode: ActivationGate::parse_mode(setting).unwrap(),
                profile: false,
            });
            let (want, want_c) = serial(&engine, &items);
            let (got, got_c) = batched(&engine, &items);
            assert_eq!(got, want, "{label} {setting}: logits");
            assert_eq!(got_c, want_c, "{label} {setting}: counters");
        }
        engine.set_activation_gate(ActivationGate::default());
        engine.set_expert_mass(Some(0.5)).unwrap();
        let (want, want_c) = serial(&engine, &items);
        let (got, got_c) = batched(&engine, &items);
        assert_eq!(got, want, "{label} mass: logits");
        assert_eq!(got_c, want_c, "{label} mass: counters");
        engine.set_expert_mass(None).unwrap();
    }
}

/// Batch validation still fails closed for MoE models (unknown state, token out of range).
#[test]
fn moe_batch_misuse_fails_closed() {
    let scratch = Scratch::new("misuse");
    let (_, engine) = engines(&scratch.0).remove(0);
    let mut s0 = engine.new_state().unwrap();
    let bad_state = [
        BatchToken {
            state: 0,
            token: 1,
            pos: 0,
            want_logits: true,
        },
        BatchToken {
            state: 5,
            token: 1,
            pos: 0,
            want_logits: true,
        },
    ];
    assert!(engine.forward_batch(&mut [&mut s0], &bad_state).is_err());
    let vocab = engine.manifest().architecture.vocab_size as u32;
    let bad_token = [
        BatchToken {
            state: 0,
            token: 1,
            pos: 0,
            want_logits: true,
        },
        BatchToken {
            state: 0,
            token: vocab,
            pos: 1,
            want_logits: true,
        },
    ];
    assert!(engine.forward_batch(&mut [&mut s0], &bad_token).is_err());
}

/// A dense model with the activation gate on: prefill chunks through the batched pass apply the gate exactly as
/// token-by-token decoding does (before RCR-3 the shared dense matvec ignored it).
#[test]
fn gated_dense_batches_match_token_path() {
    let scratch = Scratch::new("dense_gate");
    let src = scratch.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let p = scratch.0.join("dense.nexus");
    compile_gguf(&src, &p, &opts()).unwrap();
    let engine = NexusEngine::load(&p, Some(512)).unwrap();
    let items = items();
    for setting in ["off", "sffn=0.5", "sdown=0.5", "keep=0.5"] {
        engine.set_activation_gate(ActivationGate {
            mode: ActivationGate::parse_mode(setting).unwrap(),
            profile: false,
        });
        let (want, want_c) = serial(&engine, &items);
        let (got, got_c) = batched(&engine, &items);
        assert_eq!(got, want, "dense {setting}: logits");
        assert_eq!(got_c, want_c, "dense {setting}: counters");
    }
}

/// RCR-3: model variants (Gemma 2 sandwich norms, GeGLU, soft-caps and sliding window; Granite scales, dense and
/// MoE) take the batched path and match the token path bit for bit, whole and cut into slices.
#[test]
fn variant_models_batch_bit_identically() {
    let scratch = Scratch::new("variants");
    let items = items();
    for family in ["gemma2", "granite", "granitemoe"] {
        let src = scratch.0.join(format!("{family}.gguf"));
        build_synthetic_variant_gguf(&src, family).unwrap();
        let p = scratch.0.join(format!("{family}.nexus"));
        compile_gguf(&src, &p, &opts()).unwrap();
        for (label, path) in [("compiled", &p), ("direct", &src)] {
            let engine = NexusEngine::load(path, Some(512)).unwrap();
            let v = &engine.manifest().architecture.variant;
            assert!(!v.is_plain(), "{family}: fixture must be a variant");
            let l0 = &engine.manifest().layers[0];
            match family {
                "gemma2" => {
                    assert!(
                        v.final_softcap.is_some()
                            && v.attn_softcap.is_some()
                            && v.sliding_window == Some(2)
                    );
                    assert!(
                        v.embed_scale.is_some() && v.ffn_activation.as_deref() == Some("gelu_tanh")
                    );
                    assert!(
                        l0.tensors.contains_key("post_attn_norm")
                            && l0.tensors.contains_key("post_ffn_norm")
                    );
                }
                "granite" => assert!(
                    v.residual_scale.is_some() && v.logit_scale.is_some() && v.attn_scale.is_some()
                ),
                _ => assert!(
                    v.residual_scale.is_some() && l0.kind == nexus_ollama::LayerKind::AttentionMoe,
                    "granitemoe: scales and MoE layers"
                ),
            }
            assert!(
                engine.batched_forward_supported(),
                "{family} {label}: should batch"
            );
            let (want, want_c) = serial(&engine, &items);
            let (got, got_c) = batched(&engine, &items);
            assert_eq!(got, want, "{family} {label}: logits");
            assert_eq!(got_c, want_c, "{family} {label}: counters");
            // The same tile cut into one slice per layer.
            let layers = engine.manifest().layers.len();
            let plan = nexus_runtime::plan_layer_slices(&engine, layers).unwrap();
            let mut states: Vec<InferenceState> =
                (0..4).map(|_| engine.new_state().unwrap()).collect();
            let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
            let mut tile = engine.cube_begin(&refs, &items).unwrap();
            for s in &plan {
                engine.cube_advance(&mut refs, &mut tile, s).unwrap();
            }
            let sliced: Vec<Option<Vec<u32>>> = engine
                .cube_finish(&mut refs, tile)
                .unwrap()
                .into_iter()
                .map(|o| o.map(|l| bits(&l)))
                .collect();
            assert_eq!(sliced, want, "{family} {label}: sliced");
        }
    }
}

/// Real-model check (skipped unless `NEXUS_REAL_BATCH_MODELS` lists model paths, comma-separated): four sessions
/// with real prompts through one batched pass equal each prompt run token by token, bit for bit.
#[test]
fn real_models_batch_bit_identically() {
    let Ok(list) = std::env::var("NEXUS_REAL_BATCH_MODELS") else {
        eprintln!("NEXUS_REAL_BATCH_MODELS not set; skipped");
        return;
    };
    let prompts = [
        "The capital of France is",
        "Write one sentence about the sea.",
        "2 + 2 =",
        "List three colours:",
    ];
    for path in list.split(',').filter(|p| !p.is_empty()) {
        let engine = NexusEngine::load(Path::new(path), Some(512)).unwrap();
        assert!(engine.batched_forward_supported(), "{path}: should batch");
        let mut items = Vec::new();
        for (s, p) in prompts.iter().enumerate() {
            for (pos, &t) in engine.prompt_token_ids(p).unwrap().iter().enumerate() {
                items.push(BatchToken {
                    state: s,
                    token: t,
                    pos,
                    want_logits: true,
                });
            }
        }
        let (want, _) = serial(&engine, &items);
        let (got, _) = batched(&engine, &items);
        let same = got.iter().zip(&want).filter(|(g, w)| g == w).count();
        eprintln!(
            "{}: {} items, {same} bit-identical, family {}",
            Path::new(path).file_name().unwrap().to_string_lossy(),
            items.len(),
            engine.manifest().architecture.family
        );
        assert_eq!(got, want, "{path}");
    }
}
