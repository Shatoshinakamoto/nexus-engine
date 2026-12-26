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

/// A signed `.nxu` for `engine`'s base whose every delta sits at 4.9 % of its base tensor's norm (under the
/// verifier's 5 % cap), written to `out`.
fn signed_update(engine: &NexusEngine, model: &Path, dir: &Path, seed: u32, out: &Path) {
    use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
    use nexus_runtime::media_signing::SigningKey;
    use nexus_runtime::nxu::{build_update, BaseRef, SignRequest, Stats};
    let (r, alpha) = (2usize, 4.0f32);
    let mut x = seed.wrapping_mul(2_654_435_761).max(1);
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        (x % 2001) as f32 / 1000.0 - 1.0
    };
    let mut tensors = Vec::new();
    for layer in &engine.manifest().layers {
        for role in [
            "q_proj",
            "k_proj",
            "v_proj",
            "o_proj",
            "gate_proj",
            "up_proj",
            "down_proj",
        ] {
            let Some(name) = layer.tensors.get(role) else {
                continue;
            };
            let entry = engine.file().tensor_entry(name).unwrap();
            let (out_d, inp) = (entry.shape[0], entry.shape[1]);
            let w = engine.file().read_tensor_f32(name).unwrap();
            let wn = w.iter().map(|v| (*v as f64).powi(2)).sum::<f64>().sqrt();
            let a: Vec<f32> = (0..r * inp).map(|_| next()).collect();
            let mut b: Vec<f32> = (0..out_d * r).map(|_| next()).collect();
            // Effective delta (alpha/r)·B·A, scaled to 4.9 % of the base norm.
            let mut dn = 0.0f64;
            for o in 0..out_d {
                for i in 0..inp {
                    let v: f32 = (0..r).map(|k| b[o * r + k] * a[k * inp + i]).sum::<f32>() * alpha
                        / r as f32;
                    dn += (v as f64).powi(2);
                }
            }
            let s = (0.049 * wn / dn.sqrt()) as f32;
            b.iter_mut().for_each(|v| *v *= s);
            let stem = name.strip_suffix(".weight").unwrap();
            for (suffix, shape, data) in
                [("lora_A", vec![r, inp], a), ("lora_B", vec![out_d, r], b)]
            {
                tensors.push(AdapterTensor {
                    name: format!("{stem}.{suffix}.weight"),
                    dtype: Dt::F32,
                    shape,
                    data: data.iter().flat_map(|v| v.to_le_bytes()).collect(),
                });
            }
        }
    }
    let key = SigningKey::load_or_create_at(&dir.join("test-update-key.pk8")).unwrap();
    let sha = file_sha256(model).unwrap();
    let base = NexusBase::new(engine.file(), sha.clone());
    let req = SignRequest {
        base: BaseRef {
            sha256: sha,
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (alpha * 1000.0) as u64,
        parent: None,
        stats: Stats {
            rows: 1,
            steps: 1,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: nexus_runtime::nxu::unix_now(),
        lifetime_s: 3600,
    };
    fs::write(out, build_update(&key, &tensors, &req).unwrap()).unwrap();
}

/// RCR-5 part 2 over HTTP: a verified update joins the model's adapter library; a chat naming it with
/// `nexus_adapter` answers exactly like the same update installed engine-wide; other chats are unaffected; unknown
/// or removed ids are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chat_requests_choose_a_library_adapter() {
    use nexus_runtime::{build_router, RuntimeAppState};
    let dir = scratch("http");
    let models = dir.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let src = dir.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let model = models.join("tiny.nexus");
    compile(&src, &model);
    let nxu = dir.0.join("a.nxu");
    {
        let e = NexusEngine::load(&model, Some(512)).unwrap();
        signed_update(&e, &model, &dir.0, 7, &nxu);
        use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
        let policy = nexus_runtime::nxu::VerifyPolicy::at(nexus_runtime::nxu::unix_now());
        let ov = LoraOverlay::from_nxu(
            &fs::read(&nxu).unwrap(),
            &NexusBase::new(e.file(), file_sha256(&model).unwrap()),
            &policy,
        )
        .unwrap();
        let mut st = e.new_state().unwrap();
        let l0 = e.forward_token(4, 0, &mut st).unwrap();
        e.set_adapter(Some(ov));
        let mut st = e.new_state().unwrap();
        let l1 = e.forward_token(4, 0, &mut st).unwrap();
        let d = l0
            .iter()
            .zip(&l1)
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(d > 1e-2, "the update barely changes the logits ({d})");
    }
    let state = Arc::new(RuntimeAppState::new(&models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let post = |path: &str, body: serde_json::Value| {
        let c = c.clone();
        let url = format!("{base}{path}");
        async move {
            let r = c.post(url).json(&body).send().await.unwrap();
            let st = r.status().as_u16();
            (st, r.json::<serde_json::Value>().await.unwrap_or_default())
        }
    };
    // Answers are compared over several prompts: since the PRC-21b SentencePiece fix (2026-12-12, 1a6f9e29) the toy
    // model answers "hello there" with one repeated token whatever the adapter, so a single prompt could not show a
    // weight change. Each comparison below joins the answers to all of them.
    const PROMPTS: [&str; 3] = ["hello there", "abc", "the cat sat on"];
    let chat = |adapter: Option<&str>, prompt: &str| {
        let mut b = serde_json::json!({
            "model": "tiny", "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 12, "temperature": 0.0
        });
        if let Some(a) = adapter {
            b["nexus_adapter"] = serde_json::json!(a);
        }
        b
    };
    let (st, added) = post(
        "/v1/nexus/adapters/library",
        serde_json::json!({"model": "tiny", "path": nxu.to_str().unwrap()}),
    )
    .await;
    assert_eq!(st, 200, "{added}");
    let id = added["update_id"].as_str().unwrap().to_string();
    assert!(added["bytes"].as_u64().unwrap() > 0);
    let listed: serde_json::Value = c
        .get(format!("{base}/v1/nexus/adapters/library"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["models"][0]["adapters"][0]["update_id"], id.as_str());
    // UIX-23: the list shows the file's name, never its folder.
    let name = nxu.file_stem().unwrap().to_str().unwrap();
    assert_eq!(listed["models"][0]["adapters"][0]["name"], name);

    let text = |v: &serde_json::Value| {
        v["choices"][0]["message"]["content"]
            .as_str()
            .unwrap()
            .to_string()
    };
    // RCR-5 part 3: the Ollama-shaped routes take the same field.
    let ollama_one = |path: &str, prompt: &str, adapter: Option<&str>, stream: bool| {
        let mut b = if path == "/api/chat" {
            serde_json::json!({"model": "tiny", "messages": [{"role": "user", "content": prompt}]})
        } else {
            serde_json::json!({"model": "tiny", "prompt": prompt})
        };
        b["stream"] = serde_json::json!(stream);
        b["options"] = serde_json::json!({"num_predict": 12, "temperature": 0.0});
        if let Some(a) = adapter {
            b["nexus_adapter"] = serde_json::json!(a);
        }
        let c = c.clone();
        let url = format!("{base}{path}");
        let chat_route = path == "/api/chat";
        async move {
            let r = c.post(url).json(&b).send().await.unwrap();
            let st = r.status().as_u16();
            let body = r.text().await.unwrap();
            // Non-streamed: one JSON object; streamed: NDJSON lines whose pieces are concatenated.
            let mut out = String::new();
            for line in body.lines().filter(|l| !l.trim().is_empty()) {
                let v: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
                let piece = if chat_route {
                    &v["message"]["content"]
                } else {
                    &v["response"]
                };
                out.push_str(piece.as_str().unwrap_or(""));
            }
            (st, out)
        }
    };
    // All prompts through one Ollama route: (first non-200 status, else 200; the answers joined by newlines).
    let ollama = |path: &'static str, adapter: Option<&str>, stream: bool| {
        let adapter = adapter.map(str::to_string);
        let ollama_one = &ollama_one;
        async move {
            let mut status = 200u16;
            let mut joined = Vec::new();
            for prompt in PROMPTS {
                let (st, out) = ollama_one(path, prompt, adapter.as_deref(), stream).await;
                if status == 200 {
                    status = st;
                }
                joined.push(out);
            }
            (status, joined.join("\n"))
        }
    };
    // All prompts through /v1/chat/completions: (first non-200 status, else 200; the answers joined by newlines).
    let chat_all = |adapter: Option<&str>| {
        let adapter = adapter.map(str::to_string);
        let (post, chat, text) = (&post, &chat, &text);
        async move {
            let mut status = 200u16;
            let mut joined = Vec::new();
            for prompt in PROMPTS {
                let (st, v) = post("/v1/chat/completions", chat(adapter.as_deref(), prompt)).await;
                if status == 200 {
                    status = st;
                }
                joined.push(if st == 200 { text(&v) } else { String::new() });
            }
            (status, joined.join("\n"))
        }
    };
    let mut api_with = Vec::new();
    let mut api_without = Vec::new();
    for path in ["/api/chat", "/api/generate"] {
        let (st, w) = ollama(path, Some(&id), false).await;
        assert_eq!(st, 200, "{path}");
        let (st, ws) = ollama(path, Some(&id), true).await;
        assert_eq!(st, 200, "{path} streamed");
        assert_eq!(ws, w, "{path}: streamed and non-streamed answers differ");
        let (_, wo) = ollama(path, None, false).await;
        assert_ne!(w, wo, "{path}: the adapter did not change the answer");
        let (st, _) = ollama(path, Some(&"0".repeat(64)), false).await;
        assert_eq!(st, 400, "{path}: unknown adapter");
        api_with.push(w);
        api_without.push(wo);
    }

    let (st, a) = chat_all(Some(&id)).await;
    assert_eq!(st, 200, "{a}");
    let (_, plain) = chat_all(None).await;
    assert_ne!(
        a, plain,
        "the adapter did not change the answer (vacuous test)"
    );
    // The same update installed engine-wide gives the per-request answer.
    let (st, _) = post(
        "/v1/nexus/adapters",
        serde_json::json!({"model": "tiny", "path": nxu.to_str().unwrap()}),
    )
    .await;
    assert_eq!(st, 200);
    let (_, wide) = chat_all(None).await;
    assert_eq!(wide, a);
    for (i, path) in ["/api/chat", "/api/generate"].into_iter().enumerate() {
        let (_, w) = ollama(path, None, false).await;
        assert_eq!(
            w, api_with[i],
            "{path}: per-request adapter differs from engine-wide install"
        );
    }
    let (st, _) = post("/v1/nexus/adapters", serde_json::json!({"model": "tiny"})).await;
    assert_eq!(st, 200);
    let (_, plain2) = chat_all(None).await;
    assert_eq!(
        plain2, plain,
        "a per-request adapter leaked into a later request"
    );
    for (i, path) in ["/api/chat", "/api/generate"].into_iter().enumerate() {
        let (_, w) = ollama(path, None, false).await;
        assert_eq!(
            w, api_without[i],
            "{path}: adapter leaked into a later request"
        );
    }

    // Unknown and removed ids are refused, never ignored.
    let (st, _) = post(
        "/v1/chat/completions",
        chat(Some(&"0".repeat(64)), PROMPTS[0]),
    )
    .await;
    assert_eq!(st, 400);
    let (st, r) = post(
        "/v1/nexus/adapters/library/remove",
        serde_json::json!({"model": "tiny", "update_id": id}),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(r["ok"], true);
    let (st, _) = post("/v1/chat/completions", chat(Some(&id), PROMPTS[0])).await;
    assert_eq!(st, 400);
}

/// RCR-5 part 3: a DeepSeek MLA session with a verified (digest-carrying) adapter reuses one merged `kv_b_proj`
/// per adapter instead of re-merging it every token; the answer equals the uncached merge, and the merges leave
/// the cache when the adapter leaves the library.
#[test]
fn mla_session_adapter_merge_is_cached_per_digest() {
    let dir = scratch("mla_cache");
    let (_, path) = models(&dir.0).remove(1);
    let engine = NexusEngine::load(&path, Some(512)).unwrap();
    let prompt: Vec<u32> = vec![3, 17, 42, 9];
    let uncached = adapter(&engine, 11);
    assert!(uncached.update_id.is_none());
    let want = run(engine
        .begin_session_with_adapter(
            prompt.clone(),
            &params(8),
            SpecOptions::off(),
            uncached.clone(),
        )
        .unwrap());
    assert_eq!(
        engine.session_adapter_cache_bytes(),
        0,
        "an adapter without a digest is never cached"
    );
    let mut ov = (*uncached).clone();
    let id = "ab".repeat(32);
    ov.update_id = Some(id.clone());
    let cached = Arc::new(ov.clone());
    for _ in 0..2 {
        let got = run(engine
            .begin_session_with_adapter(
                prompt.clone(),
                &params(8),
                SpecOptions::off(),
                cached.clone(),
            )
            .unwrap());
        assert_eq!(got, want, "cached merge changes the answer");
    }
    assert!(
        engine.session_adapter_cache_bytes() > 0,
        "merge was not cached"
    );
    assert_eq!(engine.register_library_adapter(ov).unwrap(), id);
    assert!(engine.remove_library_adapter(&id));
    assert_eq!(
        engine.session_adapter_cache_bytes(),
        0,
        "removed adapter's merges stayed cached"
    );
}
