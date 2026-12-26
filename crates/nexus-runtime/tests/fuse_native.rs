// =============================================================================
// File: crates/nexus-runtime/tests/fuse_native.rs
// Purpose: End-to-end tests of the real fuse backend through the live HTTP
//          route `POST /v1/nexus/jobs/fuse` (mock audit MA-05 / MA-11 /
//          MA-12): three-way safetensors linear fuse checked value by value,
//          two-way fuse equal to the verified two-model merger, GGUF inputs
//          with mixed Q4_0 / Q8_0 / F16 / F32 tensors fused to a GGUF whose
//          metadata and tokenizer survive, the fused GGUF converted to `.nxm`
//          by the normal convert job, and the refusals (unlike architectures,
//          bad weights, traversal, symlinks, overwrite on publish).
// Inputs:  synthetic models written into a per-test scratch folder.
// Security: exercises CWE-20 (parameter bounds), CWE-22 (model reference
//          confinement), CWE-59 (symlink refusal, no overwrite), CWE-345
//          (digest binding, measured report).
// Dependencies: the crate under test, `nexus_ollama` fixtures, reqwest, tokio.
// =============================================================================

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_runtime::growth_limits::GrowthLimits;
use nexus_runtime::native_io::{decode, encode, Dt};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn scratch(label: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fuse_{label}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn normal(&mut self) -> f32 {
        let mut s = 0f32;
        for _ in 0..4 {
            s += ((self.next() >> 40) as f32) / 8_388_608.0 - 1.0;
        }
        s * 0.5
    }
}

type Tensor = (String, Dt, Vec<usize>, Vec<f32>);

fn tensors(seed: u64) -> Vec<Tensor> {
    let mut r = Rng(seed);
    let mut mk = |name: &str, shape: Vec<usize>, dt: Dt| -> Tensor {
        let n: usize = shape.iter().product();
        let v: Vec<f32> = (0..n).map(|_| r.normal()).collect();
        (name.to_string(), dt, shape, decode(dt, &encode(dt, &v)))
    };
    vec![
        mk("model.embed_tokens.weight", vec![40, 24], Dt::F32),
        mk(
            "model.layers.0.self_attn.q_proj.weight",
            vec![24, 24],
            Dt::Bf16,
        ),
        mk("model.layers.0.mlp.up_proj.weight", vec![48, 24], Dt::F16),
        mk("model.norm.weight", vec![24], Dt::F32),
    ]
}

fn perturb(a: &[Tensor], seed: u64) -> Vec<Tensor> {
    let mut r = Rng(seed);
    a.iter()
        .map(|(n, d, s, v)| {
            let w: Vec<f32> = v.iter().map(|x| x + 0.05 * r.normal()).collect();
            (n.clone(), *d, s.clone(), decode(*d, &encode(*d, &w)))
        })
        .collect()
}

fn write_st(path: &Path, ts: &[Tensor]) {
    let owned: Vec<(String, &'static str, Vec<usize>, Vec<u8>)> = ts
        .iter()
        .map(|(n, d, s, v)| (n.clone(), d.name(), s.clone(), encode(*d, v)))
        .collect();
    let borrowed: Vec<(&str, &str, Vec<usize>, Vec<u8>)> = owned
        .iter()
        .map(|(n, d, s, b)| (n.as_str(), *d, s.clone(), b.clone()))
        .collect();
    nexus_ollama::synth::write_safetensors_file(path, &BTreeMap::new(), &borrowed).unwrap();
}

struct Live {
    base: String,
    client: reqwest::Client,
    _server: tokio::task::JoinHandle<()>,
}

async fn live(models: &Path) -> Live {
    fs::create_dir_all(models).unwrap();
    let state = RuntimeAppState::with_persistence(models, Some(512), None);
    serve(Arc::new(state)).await
}

/// Serves a prepared runtime state on a free loopback port.
async fn serve(state: Arc<RuntimeAppState>) -> Live {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Live {
        base: format!("http://{addr}"),
        client: nexus_tls::http_client(),
        _server: server,
    }
}

impl Live {
    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let r = self
            .client
            .post(format!("{}{path}", self.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, r.json().await.unwrap_or(Value::Null))
    }
    async fn get(&self, path: &str) -> Value {
        let r = self
            .client
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap();
        r.json().await.unwrap_or(Value::Null)
    }
    async fn wait(&self, id: &str) -> Value {
        for _ in 0..6000 {
            let j = self.get(&format!("/v1/nexus/jobs/{id}")).await;
            if matches!(
                j["state"].as_str(),
                Some("completed" | "failed" | "cancelled")
            ) {
                return j;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("job {id} did not finish");
    }
    /// Submits a fuse, waits, returns (record, result).
    async fn fuse(&self, body: Value) -> (Value, Value) {
        let (s, j) = self.post("/v1/nexus/jobs/fuse", body).await;
        assert_eq!(s, 202, "{j}");
        let id = j["job"]["id"].as_str().unwrap().to_string();
        let rec = self.wait(&id).await;
        let res = self.get(&format!("/v1/nexus/jobs/{id}/result")).await;
        (rec, res)
    }
}

fn read_st(path: &Path) -> BTreeMap<String, Vec<f32>> {
    let m = nexus_ollama::SafetensorsModel::open(path).unwrap();
    m.tensors
        .iter()
        .map(|t| (t.name.clone(), m.read_tensor_f32(&t.name).unwrap()))
        .collect()
}

#[tokio::test]
async fn three_way_linear_fuse_is_the_weighted_mean_and_is_published() {
    let sc = scratch("lin3");
    let models = sc.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let a = tensors(1);
    let b = perturb(&a, 2);
    let c = perturb(&a, 3);
    write_st(&models.join("a.safetensors"), &a);
    write_st(&models.join("b.safetensors"), &b);
    write_st(&models.join("c.safetensors"), &c);
    fs::write(models.join("config.json"), br#"{"model_type":"llama"}"#).unwrap();
    let lv = live(&models).await;
    let w = [0.5f64, 0.3, 0.2];
    let (rec, res) = lv
        .fuse(json!({"method": "linear", "models": ["a.safetensors", "b.safetensors", "c.safetensors"],
            "weights": w, "output_name": "abc-fused", "confirmed": true}))
        .await;
    assert_eq!(rec["state"], "completed", "{rec} {res}");
    assert_eq!(res["report"]["models"], 3);
    assert_eq!(res["published"]["ok"], true, "{res}");
    // The fused file is in the models folder, value-for-value the weighted mean.
    assert_eq!(res["published"]["name"], "abc-fused/model.safetensors");
    // The first model's config sidecar travels with the fused weights.
    assert_eq!(
        fs::read(models.join("abc-fused").join("config.json")).unwrap(),
        br#"{"model_type":"llama"}"#
    );
    let out = read_st(&models.join("abc-fused").join("model.safetensors"));
    for (i, (name, dt, _, va)) in a.iter().enumerate() {
        let (vb, vc) = (&b[i].3, &c[i].3);
        let want: Vec<f32> = (0..va.len())
            .map(|k| {
                let mut acc = 0f32;
                acc += w[0] as f32 * va[k];
                acc += w[1] as f32 * vb[k];
                acc += w[2] as f32 * vc[k];
                acc
            })
            .collect();
        assert_eq!(out[name], decode(*dt, &encode(*dt, &want)), "{name}");
    }
    // Measured cosines to each parent are reported, not constants.
    let cos = res["report"]["mean_cosine_to_parents"].as_array().unwrap();
    assert_eq!(cos.len(), 3);
    assert!(cos
        .iter()
        .all(|c| c.as_f64().unwrap() > 0.9 && c.as_f64().unwrap() < 1.0));
    // A second publish under the same name never overwrites.
    let (rec2, res2) = lv
        .fuse(
            json!({"method": "linear", "models": ["a.safetensors", "b.safetensors"],
            "weights": [0.5, 0.5], "output_name": "abc-fused", "confirmed": true}),
        )
        .await;
    assert_eq!(rec2["state"], "completed");
    assert_eq!(res2["published"]["ok"], false);
}

#[tokio::test]
async fn two_way_fuse_equals_the_two_model_merger() {
    let sc = scratch("two");
    let models = sc.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let a = tensors(11);
    let b = perturb(&a, 12);
    let base = perturb(&a, 13);
    let (pa, pb, pbase) = (
        models.join("a.safetensors"),
        models.join("b.safetensors"),
        models.join("base.safetensors"),
    );
    write_st(&pa, &a);
    write_st(&pb, &b);
    write_st(&pbase, &base);
    let lv = live(&models).await;
    for method in ["slerp", "ties", "dare"] {
        let with_base = method != "slerp";
        let mut body = json!({"method": method, "models": ["a.safetensors", "b.safetensors"], "weights": [0.6, 0.4],
            "output_name": format!("f-{method}"), "confirmed": true, "seed": 9});
        if with_base {
            body["base"] = json!("base.safetensors");
        }
        let (rec, res) = lv.fuse(body).await;
        assert_eq!(rec["state"], "completed", "{method}: {rec} {res}");
        let fused = read_st(&models.join(format!("f-{method}")).join("model.safetensors"));
        // The same merge through the verified two-model kernels.
        let mp = nexus_runtime::merge_native::MergeParams {
            method: nexus_runtime::merge_native::NativeMergeMethod::parse(method).unwrap(),
            t: 0.4,
            density: 0.5,
            drop: 0.3,
            seed: 9,
        };
        for (i, (name, dt, shape, va)) in a.iter().enumerate() {
            let want = nexus_runtime::merge_native::merge_tensor(
                &mp,
                name,
                shape.len(),
                va,
                &b[i].3,
                if with_base { Some(&base[i].3) } else { None },
            )
            .unwrap();
            assert_eq!(
                fused[name],
                decode(*dt, &encode(*dt, &want)),
                "{method} {name}"
            );
        }
    }
}

/// Writes model B: a copy of A whose F16 and F32 tensors are nudged, so the
/// fuse has something to average while the quantised tensors stay equal.
fn nudged_gguf(a: &Path, b: &Path) {
    let g = nexus_ollama::GgufFile::open(a).unwrap();
    let mut bytes = fs::read(a).unwrap();
    for t in &g.tensors {
        let off = t.abs_offset as usize;
        match t.dtype_name.as_str() {
            "F32" => {
                for k in 0..t.num_elements {
                    let o = off + 4 * k;
                    let v = f32::from_le_bytes(bytes[o..o + 4].try_into().unwrap()) + 0.01;
                    bytes[o..o + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
            "F16" => {
                for k in 0..t.num_elements {
                    let o = off + 2 * k;
                    let v = nexus_ollama::quant::f16_to_f32(u16::from_le_bytes([
                        bytes[o],
                        bytes[o + 1],
                    ])) + 0.01;
                    bytes[o..o + 2]
                        .copy_from_slice(&nexus_ollama::quant::f32_to_f16(v).to_le_bytes());
                }
            }
            _ => {}
        }
    }
    fs::write(b, bytes).unwrap();
}

#[tokio::test]
async fn gguf_models_fuse_to_a_gguf_that_converts_to_nxm() {
    let sc = scratch("gguf");
    let models = sc.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let pa = models.join("syn-a.gguf");
    nexus_ollama::synth::build_synthetic_transformer_gguf(&pa).unwrap();
    // Model B as an Ollama-style extensionless blob, to prove blobs are accepted.
    let blob = format!("sha256-{}", "ab".repeat(32));
    nudged_gguf(&pa, &models.join(&blob));
    let lv = live(&models).await;
    let (rec, res) = lv
        .fuse(
            json!({"method": "linear", "models": ["syn-a.gguf", blob], "weights": [0.5, 0.5],
            "output_name": "syn-fused", "confirmed": true}),
        )
        .await;
    assert_eq!(rec["state"], "completed", "{rec} {res}");
    assert_eq!(res["report"]["family"], "gguf");
    let out = models.join("syn-fused.gguf");
    let ga = nexus_ollama::GgufFile::open(&pa).unwrap();
    let gb = nexus_ollama::GgufFile::open(models.join(&blob)).unwrap();
    let go = nexus_ollama::GgufFile::open(&out).unwrap();
    // Metadata and tokenizer of the first model survive; the file type says F16.
    assert_eq!(go.architecture(), ga.architecture());
    assert_eq!(
        go.get_meta("tokenizer.ggml.tokens"),
        ga.get_meta("tokenizer.ggml.tokens")
    );
    assert_eq!(
        go.get_meta("nexus.fuse.method").and_then(|v| v.as_str()),
        Some("linear")
    );
    assert_eq!(go.tensors.len(), ga.tensors.len());
    for t in &ga.tensors {
        let (x, y) = (
            ga.read_tensor_f32(&t.name).unwrap(),
            gb.read_tensor_f32(&t.name).unwrap(),
        );
        let z = go.read_tensor_f32(&t.name).unwrap();
        let oi = go.tensor_info(&t.name).unwrap();
        assert_eq!(
            oi.dtype_name,
            if t.ggml_dims.len() >= 2 { "F16" } else { "F32" },
            "{}",
            t.name
        );
        for k in 0..x.len() {
            let want = 0.5 * x[k] + 0.5 * y[k];
            let tol = if oi.dtype_name == "F16" {
                1e-3 + want.abs() * 1e-3
            } else {
                1e-6
            };
            assert!(
                (z[k] - want).abs() <= tol,
                "{} [{k}] {} vs {}",
                t.name,
                z[k],
                want
            );
        }
    }
    // The fused GGUF goes through the normal convert job into .nxm.
    let (s, j) = lv
        .post(
            "/v1/nexus/jobs/convert",
            json!({"source": "syn-fused.gguf", "output_name": "syn-fused.nxm",
            "policy": "q8_0", "format": "nxm-v2", "accept_low_fidelity": true}),
        )
        .await;
    assert_eq!(s, 202, "{j}");
    let crec = lv.wait(j["job"]["id"].as_str().unwrap()).await;
    assert_eq!(crec["state"], "completed", "{crec}");
    assert!(models.join("syn-fused.nxm").is_file());
}

/// The parameter and storage caps of the growth limits bind merges: over the HTTP route before a job exists, and in
/// the runner for a job made on another route. Before 2026-12-26 a merge ran whatever the caps said.
#[tokio::test]
async fn the_growth_limits_bind_a_merge_before_anything_is_written() {
    let sc = scratch("growth");
    let models = sc.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let a = tensors(31);
    let (pa, pb) = (models.join("a.safetensors"), models.join("b.safetensors"));
    write_st(&pa, &a);
    write_st(&pb, &perturb(&a, 32));
    // The planned size is the exact size: F32 tensors take 4 bytes per value, F16 and BF16 take 2.
    let parameters: u64 = a.iter().map(|t| t.3.len() as u64).sum();
    let bytes: u64 = a.iter().map(|t| encode(t.1, &t.3).len() as u64).sum();
    assert_eq!((parameters, bytes), (2712, 7392));
    let (path, family) =
        nexus_runtime::fuse_native::validate_model_path(&pa.to_string_lossy()).unwrap();
    assert_eq!(
        nexus_runtime::fuse_native::planned_size(&path, family).unwrap(),
        (parameters, bytes)
    );

    let state = Arc::new(RuntimeAppState::with_persistence(&models, Some(512), None));
    let lv = serve(Arc::clone(&state)).await;
    let limit = |max_parameters: Option<u64>, max_storage_bytes: Option<u64>| GrowthLimits {
        max_parameters,
        max_storage_bytes,
        min_free_disk_bytes: 0,
    };
    let fuse = json!({"method": "linear", "models": ["a.safetensors", "b.safetensors"], "weights": [0.5, 0.5],
        "output_name": "capped", "confirmed": true});
    for (limits, word) in [
        (limit(Some(parameters - 1), None), "parameter cap"),
        (limit(None, Some(bytes - 1)), "storage cap"),
    ] {
        *state.growth_limits.write().await = Ok(limits);
        let (s, j) = lv.post("/v1/nexus/jobs/fuse", fuse.clone()).await;
        assert_eq!(s, 422, "{j}");
        let e = j["error"].as_str().unwrap();
        assert!(e.starts_with("merge refused") && e.contains(word), "{e}");
        // This route makes the job first; the runner refuses it before it writes.
        let sha = |p: &Path| nexus_runtime::fuse_native::model_digest(p).unwrap();
        let (s, j) = lv
            .post(
                "/v1/nexus/jobs/merge",
                json!({"backend": "nexus-native", "method": "linear", "recipe_blob_sha256": "a".repeat(64),
                    "input_digests": [sha(&pa), sha(&pb)], "local_model_paths": [&pa, &pb],
                    "output_name": "capped", "confirmed": true, "native": {"t": 0.5}}),
            )
            .await;
        assert_eq!(s, 202, "{j}");
        let rec = lv.wait(j["job"]["id"].as_str().unwrap()).await;
        assert_eq!(rec["state"], "failed", "{rec}");
        assert!(rec["error"].as_str().unwrap().contains(word), "{rec}");
    }
    // A broken policy refuses too; it never means "no limits".
    *state.growth_limits.write().await = Err("broken".into());
    assert_eq!(lv.post("/v1/nexus/jobs/fuse", fuse.clone()).await.0, 422);
    assert!(!models.join("capped").exists());
    // Exactly at both caps the merge runs.
    *state.growth_limits.write().await = Ok(limit(Some(parameters), Some(bytes)));
    let (rec, res) = lv.fuse(fuse).await;
    assert_eq!(rec["state"], "completed", "{rec} {res}");
    assert_eq!(res["report"]["parameters"], parameters);
}

#[tokio::test]
async fn bad_fuse_requests_are_refused() {
    let sc = scratch("refuse");
    let models = sc.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let a = tensors(21);
    write_st(&models.join("a.safetensors"), &a);
    write_st(&models.join("b.safetensors"), &perturb(&a, 22));
    // An unlike architecture: one tensor fewer.
    write_st(&models.join("odd.safetensors"), &a[..3]);
    let lv = live(&models).await;
    let ok = |m: Value, w: Value| json!({"method": "linear", "models": m, "weights": w, "output_name": "x", "confirmed": true});
    // Weights must add up to 1; one per model; 2..=8 models.
    for body in [
        ok(json!(["a.safetensors", "b.safetensors"]), json!([0.5, 0.4])),
        ok(json!(["a.safetensors", "b.safetensors"]), json!([1.0])),
        ok(json!(["a.safetensors"]), json!([1.0])),
        ok(
            json!(["../a.safetensors", "b.safetensors"]),
            json!([0.5, 0.5]),
        ),
        ok(
            json!(["a.safetensors", "missing.safetensors"]),
            json!([0.5, 0.5]),
        ),
        json!({"method": "ties", "models": ["a.safetensors", "b.safetensors"], "weights": [0.5, 0.5], "output_name": "x", "confirmed": true}),
        json!({"method": "slerp", "models": ["a.safetensors", "b.safetensors", "a.safetensors"], "weights": [0.4, 0.3, 0.3], "output_name": "x", "confirmed": true}),
    ] {
        let (s, j) = lv.post("/v1/nexus/jobs/fuse", body.clone()).await;
        assert_eq!(s, 422, "{body} -> {j}");
    }
    // Without the explicit confirmation the production gate refuses.
    let mut unconfirmed = ok(json!(["a.safetensors", "b.safetensors"]), json!([0.5, 0.5]));
    unconfirmed["confirmed"] = json!(false);
    assert_eq!(lv.post("/v1/nexus/jobs/fuse", unconfirmed).await.0, 422);
    // A symlinked model is refused.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            models.join("a.safetensors"),
            models.join("link.safetensors"),
        )
        .unwrap();
        let (s, _) = lv
            .post(
                "/v1/nexus/jobs/fuse",
                ok(
                    json!(["link.safetensors", "b.safetensors"]),
                    json!([0.5, 0.5]),
                ),
            )
            .await;
        assert_eq!(s, 422);
    }
    // Unlike architectures are accepted at submit but the job fails before writing.
    let (rec, _) = lv
        .fuse(ok(
            json!(["a.safetensors", "odd.safetensors"]),
            json!([0.5, 0.5]),
        ))
        .await;
    assert_eq!(rec["state"], "failed");
    assert!(
        rec["error"]
            .as_str()
            .unwrap()
            .contains("unlike architectures"),
        "{rec}"
    );
    assert!(!models.join("x.safetensors").exists());
}
