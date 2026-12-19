// =============================================================================
// File: crates/nexus-runtime/tests/adapter_generations_http.rs
// Purpose: Proves roadmap row NT-05 end to end over HTTP on a real compiled `.nexus` model: a verified `.nxu` is
//          stored as a generation, enabled, and applied again automatically when a fresh server loads the model;
//          the stored copy is pinned by hash (a flipped byte is refused and the plain base is served); disable and
//          delete work; the base file is never written.
// Inputs/Outputs: a synthetic transformer compiled into a per-test scratch directory under CARGO_TARGET_TMPDIR
//                 (removed on drop); a deterministic signed update built in the test. Loopback HTTP only.
// Security controls exercised: full verification before storing and before applying (CWE-345), hash pin of the
//   stored copy (CWE-353, CWE-494), fail closed to the plain base, unknown body keys refused (CWE-20).
// Dependencies: nexus_runtime, nexus_ollama synthetic fixture builders, reqwest (dev-dependency).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::native_io::Dt;
use nexus_runtime::nxu::AdapterTensor;
use nexus_runtime::{build_router, NexusEngine, RuntimeAppState};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A signed `.nxu` for `model` whose every delta sits at 4.9 % of its base tensor's norm (under the 5 % cap).
fn signed_update(model: &Path, dir: &Path, seed: u32, parent: Option<String>) -> Vec<u8> {
    use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
    use nexus_runtime::media_signing::SigningKey;
    use nexus_runtime::nxu::{build_update, BaseRef, SignRequest, Stats};
    let engine = NexusEngine::load(model, Some(512)).unwrap();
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
        parent,
        stats: Stats {
            rows: 1,
            steps: 1,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: nexus_runtime::nxu::unix_now(),
        lifetime_s: 3600,
    };
    build_update(&key, &tensors, &req).unwrap()
}

/// Starts a fresh server (a new runtime state, as after a restart) on `models`; returns its base URL.
async fn serve(models: &Path) -> String {
    let state = Arc::new(RuntimeAppState::new(models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

async fn post(
    c: &reqwest::Client,
    url: String,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let r = c.post(url).json(&body).send().await.unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or_default())
}

/// Prompts for every answer comparison. Since the PRC-21b SentencePiece fix (2026-12-12, 1a6f9e29) the toy model
/// answers "hello there" with one repeated token whatever the adapter, so a single prompt could not show a weight
/// change; [`answer`] joins the answers to all of them.
const PROMPTS: [&str; 3] = ["hello there", "abc", "the cat sat on"];

/// Greedy answers to [`PROMPTS`] through `/v1/chat/completions`, joined by newlines.
async fn answer(c: &reqwest::Client, base: &str) -> String {
    let mut joined = Vec::new();
    for prompt in PROMPTS {
        let body = serde_json::json!({
            "model": "tiny", "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 12, "temperature": 0.0
        });
        let (st, v) = post(c, format!("{base}/v1/chat/completions"), body).await;
        assert_eq!(st, 200, "{v}");
        joined.push(
            v["choices"][0]["message"]["content"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    joined.join("\n")
}

async fn listing(c: &reqwest::Client, base: &str) -> serde_json::Value {
    c.get(format!("{base}/v1/nexus/adapters/generations"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generations_persist_apply_on_load_and_fail_closed() {
    // The scratch volume may be small; this test is about generations, not the free-space floor.
    std::env::set_var("NEXUS_GROWTH_MIN_FREE_GIB", "0");
    let dir = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("gens_http_{}", std::process::id())),
    );
    let _ = fs::remove_dir_all(&dir.0);
    let models = dir.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let src = dir.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let model = models.join("tiny.nexus");
    compile_gguf(
        &src,
        &model,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let base_hash = nexus_runtime::nxu::sha256_hex(&fs::read(&model).unwrap());
    let u1 = dir.0.join("g1.nxu");
    fs::write(&u1, signed_update(&model, &dir.0, 7, None)).unwrap();
    let c = nexus_tls::http_client();

    // First server: plain answer, then add + enable a generation.
    let s1 = serve(&models).await;
    let plain = answer(&c, &s1).await;
    let gen = format!("{s1}/v1/nexus/adapters/generations");
    let (st, v) = post(&c, gen.clone(), serde_json::json!({"model": "tiny", "action": "add", "path": u1.to_str().unwrap(), "enable": true})).await;
    assert_eq!(st, 200, "{v}");
    let id = v["generation"]["update_id"].as_str().unwrap().to_string();
    assert!(v["status"].as_str().unwrap().starts_with("applied"), "{v}");
    let adapted = answer(&c, &s1).await;
    assert_ne!(
        adapted, plain,
        "the generation did not change the answer (vacuous test)"
    );
    // A second generation, trained "from" the first, is stored but not enabled.
    let u2 = dir.0.join("g2.nxu");
    fs::write(&u2, signed_update(&model, &dir.0, 11, Some(id.clone()))).unwrap();
    let (st, v2) = post(
        &c,
        gen.clone(),
        serde_json::json!({"model": "tiny", "action": "add", "path": u2.to_str().unwrap()}),
    )
    .await;
    assert_eq!(st, 200, "{v2}");
    let id2 = v2["generation"]["update_id"].as_str().unwrap().to_string();
    let (st, ch) = post(
        &c,
        gen.clone(),
        serde_json::json!({"model": "tiny", "action": "chain", "update_id": &id2[..12]}),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ch["chain"][1]["update_id"], id.as_str());
    // Unknown keys and actions are refused.
    let (st, _) = post(
        &c,
        gen.clone(),
        serde_json::json!({"model": "tiny", "action": "enable", "evil": 1}),
    )
    .await;
    assert!(st == 422 || st == 400, "{st}");
    let (st, _) = post(
        &c,
        gen.clone(),
        serde_json::json!({"model": "tiny", "action": "rm"}),
    )
    .await;
    assert_eq!(st, 422);

    // "Restart": a new server applies the enabled generation when it loads the model, with no install call.
    let s2 = serve(&models).await;
    assert_eq!(
        answer(&c, &s2).await,
        adapted,
        "the enabled generation was not applied at load"
    );
    let l = listing(&c, &s2).await;
    let m = &l["models"][0];
    assert_eq!(m["enabled"], id.as_str());
    assert_eq!(m["in_use"], id.as_str());
    assert_eq!(m["last_load"], format!("applied {id}"));
    assert_eq!(m["generations"].as_array().unwrap().len(), 2);
    assert_eq!(m["generations"][1]["parent_present"], true);

    // Tamper with the stored copy: a fresh server refuses it and serves the plain base.
    let store = models.join(".nexus-generations");
    let folder = fs::read_dir(&store)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    let f = folder.join(format!("gen-{}.nxu", &id[..16]));
    let good = fs::read(&f).unwrap();
    let mut bad = good.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    fs::remove_file(&f).unwrap();
    fs::write(&f, &bad).unwrap();
    let s3 = serve(&models).await;
    assert_eq!(
        answer(&c, &s3).await,
        plain,
        "a changed generation must never be applied"
    );
    let l = listing(&c, &s3).await;
    assert!(
        l["models"][0]["last_load"]
            .as_str()
            .unwrap()
            .starts_with("refused: hash_mismatch"),
        "{l}"
    );
    assert!(l["models"][0]["in_use"].is_null());
    fs::remove_file(&f).unwrap();
    fs::write(&f, &good).unwrap();

    // Switch to the second generation, then disable; delete needs the order child-first and not enabled.
    let s4 = serve(&models).await;
    let (st, v) = post(
        &c,
        format!("{s4}/v1/nexus/adapters/generations"),
        serde_json::json!({"model": "tiny", "action": "enable", "update_id": id2}),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let second = answer(&c, &s4).await;
    assert_ne!(second, adapted);
    let g4 = format!("{s4}/v1/nexus/adapters/generations");
    let (st, _) = post(
        &c,
        g4.clone(),
        serde_json::json!({"model": "tiny", "action": "delete", "update_id": id}),
    )
    .await;
    assert_eq!(st, 422, "a parent with a stored child is kept");
    let (st, _) = post(
        &c,
        g4.clone(),
        serde_json::json!({"model": "tiny", "action": "disable"}),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        answer(&c, &s4).await,
        plain,
        "disable takes the adapter off at once"
    );
    for i in [&id2, &id] {
        let (st, v) = post(
            &c,
            g4.clone(),
            serde_json::json!({"model": "tiny", "action": "delete", "update_id": i}),
        )
        .await;
        assert_eq!(st, 200, "{v}");
    }
    assert_eq!(
        listing(&c, &s4).await["models"][0]["generations"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // The base model file was never written.
    assert_eq!(
        nexus_runtime::nxu::sha256_hex(&fs::read(&model).unwrap()),
        base_hash
    );
}

/// The `generations` command manages the same store offline: add (verified), list, chain, enable, disable, delete,
/// and refuses a tampered update and an unsafe model name.
#[test]
fn generations_cli_manages_the_store() {
    std::env::set_var("NEXUS_GROWTH_MIN_FREE_GIB", "0");
    let dir = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("gens_cli_{}", std::process::id())),
    );
    let _ = fs::remove_dir_all(&dir.0);
    let models = dir.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let src = dir.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let model = models.join("tiny.nexus");
    compile_gguf(
        &src,
        &model,
        &CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let u = dir.0.join("g.nxu");
    let bytes = signed_update(&model, &dir.0, 5, None);
    fs::write(&u, &bytes).unwrap();
    let run = |args: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
            .arg("generations")
            .arg("--models-dir")
            .arg(&models)
            .args(args)
            .output()
            .unwrap();
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).to_string(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let mut bad = bytes.clone();
    bad[200] ^= 1;
    let bf = dir.0.join("bad.nxu");
    fs::write(&bf, &bad).unwrap();
    let (ok, _, _) = run(&["add", "tiny", bf.to_str().unwrap()]);
    assert!(!ok, "a tampered update is refused");
    let (ok, _, _) = run(&["add", "../tiny", u.to_str().unwrap()]);
    assert!(!ok, "an unsafe model name is refused");
    let (ok, out, err) = run(&["add", "tiny", u.to_str().unwrap(), "--enable"]);
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let id = v["added"]["update_id"].as_str().unwrap().to_string();
    let (ok, out, _) = run(&["list"]);
    assert!(ok);
    assert!(out.contains(&id));
    let (ok, out, _) = run(&["chain", "tiny", &id[..10]]);
    assert!(ok && out.contains(&id));
    assert!(
        !run(&["delete", "tiny", &id]).0,
        "the enabled generation is kept"
    );
    assert!(run(&["disable", "tiny"]).0);
    assert!(run(&["enable", "tiny", &id[..8]]).0);
    assert!(run(&["disable", "tiny"]).0);
    assert!(run(&["delete", "tiny", &id]).0);
}
