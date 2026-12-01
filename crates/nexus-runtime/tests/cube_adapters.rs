// =============================================================================
// File: crates/nexus-runtime/tests/cube_adapters.rs
// Purpose: Proves task RCR-5 of the Rubik's Cube runtime (per-session adapters): sessions on ONE loaded model with
//          different LoRA adapters (or none) give exactly what they would give alone with that adapter installed
//          engine-wide - in a stepwise session, inside one mixed batched pass, and through the batching scheduler.
//          Covers a dense model and a DeepSeek MLA model (the merged kv_b_proj path).
// Inputs/Outputs: synthetic models compiled into a per-test scratch directory under CARGO_TARGET_TMPDIR (removed on
//                 drop); adapters are deterministic pseudo-random LoRA factors built in the test. No network.
// Security controls exercised: adapters are built through `LoraOverlay::from_tensors`, which shape-checks every
//   factor against the base (CWE-20, CWE-787); a session's adapter never leaks into another session (isolation).
// Dependencies: nexus_runtime, nexus_ollama synthetic fixture builders.
// =============================================================================

use nexus_ollama::{
    build_synthetic_deepseek2_gguf, build_synthetic_transformer_gguf, compile_gguf, CompileOptions,
    QuantPolicy,
};
use nexus_runtime::lora_overlay::LoraOverlay;
use nexus_runtime::native_io::Dt;
use nexus_runtime::nxu::AdapterTensor;
use nexus_runtime::serving::BatchingConfig;
use nexus_runtime::{BatchToken, GenParams, InferenceState, NexusEngine, SpecOptions};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Per-test scratch directory, deleted on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(label: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cube_adapters_{label}_{}", std::process::id()));
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

fn compile(src: &Path, out: &Path) {
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(src, out, &opts).unwrap();
}

/// The dense and DeepSeek-V2 (MLA) fixtures, compiled.
fn models(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let d = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&d).unwrap();
    let dense = dir.join("dense.nexus");
    compile(&d, &dense);
    let m = dir.join("ds2.gguf");
    build_synthetic_deepseek2_gguf(&m, false).unwrap();
    let mla = dir.join("ds2.nexus");
    compile(&m, &mla);
    vec![("dense", dense), ("deepseek-mla", mla)]
}

/// Deterministic LoRA factors (rank 2) for every attention / MLP projection the base has, seeded by `seed`.
fn adapter(engine: &NexusEngine, seed: u32) -> Arc<LoraOverlay> {
    let roles = [
        "q_proj",
        "v_proj",
        "o_proj",
        "kv_b_proj",
        "down_proj",
        "up_proj",
    ];
    let mut x = seed.wrapping_mul(2_654_435_761).max(1);
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        (x % 2001) as f32 / 1000.0 - 1.0
    };
    let r = 2usize;
    let mut tensors = Vec::new();
    for layer in &engine.manifest().layers {
        for role in roles {
            let Some(name) = layer.tensors.get(role) else {
                continue;
            };
            let Some(entry) = engine.file().tensor_entry(name) else {
                continue;
            };
            if entry.shape.len() != 2 {
                continue;
            }
            let (out, inp) = (entry.shape[0], entry.shape[1]);
            let stem = name.strip_suffix(".weight").unwrap();
            let a: Vec<u8> = (0..r * inp)
                .flat_map(|_| (0.2 * next()).to_le_bytes())
                .collect();
            let b: Vec<u8> = (0..out * r)
                .flat_map(|_| (0.2 * next()).to_le_bytes())
                .collect();
            tensors.push(AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![r, inp],
                data: a,
            });
            tensors.push(AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F32,
                shape: vec![out, r],
                data: b,
            });
        }
    }
    Arc::new(LoraOverlay::from_tensors(engine.file(), &tensors, 4.0).unwrap())
}

fn params(n: usize) -> GenParams {
    GenParams {
        max_tokens: n,
        temperature: 0.0,
        repetition_penalty: 1.0,
        ..GenParams::default()
    }
}

/// Greedy output of one stepwise session.
fn run(mut s: nexus_runtime::GenSession<'_>) -> Vec<u32> {
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut cb = |_: u32, _: &str| true;
    while !s.is_done() {
        s.step(&mut cb).unwrap();
    }
    s.finish(&mut cb).token_ids
}

/// Reference: a fresh engine with `ad` installed engine-wide (the pre-RCR-5 way).
fn reference(path: &Path, ad: Option<&Arc<LoraOverlay>>, prompt: &[u32], n: usize) -> Vec<u32> {
    let e = NexusEngine::load(path, Some(512)).unwrap();
    e.set_adapter(ad.map(|a| (**a).clone()));
    run(e
        .begin_session(prompt.to_vec(), &params(n), SpecOptions::off())
        .unwrap())
}

#[test]
fn session_adapters_equal_engine_wide_adapters() {
    let dir = scratch("session");
    for (label, path) in models(&dir.0) {
        let engine = NexusEngine::load(&path, Some(512)).unwrap();
        let (a, b) = (adapter(&engine, 7), adapter(&engine, 99));
        let prompt = vec![4u32, 9, 3, 7, 5];
        let want_base = reference(&path, None, &prompt, 10);
        let want_a = reference(&path, Some(&a), &prompt, 10);
        let want_b = reference(&path, Some(&b), &prompt, 10);
        assert_ne!(
            want_a, want_base,
            "{label}: adapter A had no effect (vacuous test)"
        );
        // One engine, no engine-wide adapter: each session carries its own.
        let got_a = run(engine
            .begin_session_with_adapter(prompt.clone(), &params(10), SpecOptions::off(), a.clone())
            .unwrap());
        let got_b = run(engine
            .begin_session_with_adapter(prompt.clone(), &params(10), SpecOptions::off(), b.clone())
            .unwrap());
        let got_base = run(engine
            .begin_session(prompt.clone(), &params(10), SpecOptions::off())
            .unwrap());
        assert_eq!(got_a, want_a, "{label}: session adapter A");
        assert_eq!(got_b, want_b, "{label}: session adapter B");
        assert_eq!(
            got_base, want_base,
            "{label}: base session after adapter sessions"
        );
    }
}

#[test]
fn one_batched_pass_serves_mixed_adapters() {
    let dir = scratch("batch");
    let path = models(&dir.0).remove(0).1; // dense: the model family with the weight-sharing batched kernel
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let ads = [Some(adapter(&engine, 7)), Some(adapter(&engine, 99)), None];
    let tokens = [4u32, 9, 3];
    // Mixed batch: three states, three adapters, one pass per position.
    let mut states: Vec<InferenceState> = (0..3).map(|_| engine.new_state().unwrap()).collect();
    for (st, ad) in states.iter_mut().zip(&ads) {
        st.set_adapter(ad.clone());
    }
    let mut mixed = Vec::new();
    for pos in 0..3 {
        let items: Vec<BatchToken> = (0..3)
            .map(|i| BatchToken {
                state: i,
                token: tokens[(i + pos) % 3],
                pos,
                want_logits: true,
            })
            .collect();
        let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
        mixed.push(engine.forward_batch(&mut refs, &items).unwrap());
    }
    // Each state alone, one token at a time, with its adapter installed engine-wide.
    for (i, ad) in ads.iter().enumerate() {
        let alone = NexusEngine::load(&path, Some(512)).unwrap();
        alone.set_adapter(ad.as_ref().map(|a| (**a).clone()));
        let mut st = alone.new_state().unwrap();
        for (pos, out) in mixed.iter().enumerate() {
            let l = alone
                .forward_token(tokens[(i + pos) % 3], pos, &mut st)
                .unwrap();
            let m = out[i].as_ref().unwrap();
            let d = l
                .iter()
                .zip(m)
                .map(|(x, y)| (x - y).abs())
                .fold(0.0f32, f32::max);
            assert!(
                d <= 1e-4,
                "item {i} pos {pos}: mixed batch differs from alone by {d}"
            );
        }
    }
}

#[test]
fn batching_scheduler_serves_mixed_adapters() {
    let dir = scratch("serve");
    let path = models(&dir.0).remove(0).1;
    let engine = Arc::new(NexusEngine::load(&path, Some(512)).unwrap());
    engine
        .enable_batching(BatchingConfig {
            enabled: true,
            ..BatchingConfig::default()
        })
        .unwrap();
    let ads = [
        Some(adapter(&engine, 7)),
        Some(adapter(&engine, 99)),
        None,
        Some(adapter(&engine, 7)),
    ];
    let prompt = vec![4u32, 9, 3, 7, 5];
    let workers: Vec<_> = ads
        .iter()
        .cloned()
        .map(|ad| {
            let e = Arc::clone(&engine);
            let prompt = prompt.clone();
            std::thread::spawn(move || {
                let req = match ad {
                    Some(a) => e
                        .submit_batched_with_adapter(prompt, &params(10), a)
                        .unwrap(),
                    None => e.submit_batched(prompt, &params(10)).unwrap(),
                };
                req.wait(|_, _| true).unwrap().token_ids
            })
        })
        .collect();
    for (ad, w) in ads.iter().zip(workers) {
        let got = w.join().unwrap();
        assert_eq!(got, reference(&path, ad.as_ref(), &prompt, 10));
    }
}
