// =============================================================================
// File: crates/nexus-runtime/tests/native_backends.rs
// Purpose: End-to-end tests of the real native production backends: merge
//          (linear, slerp, TIES, DARE), LoRA merge, quantise, small CPU train
//          and LoRA fine-tune, driven through the live HTTP routes and the job
//          record, exactly as the desktop apps and the CLI drive them.
//          TEST CODE: not shipped, not read by product code.
// Inputs:  Synthetic checkpoints and datasets generated in a private scratch
//          folder from a seeded PRNG (no network, no models). When python3 with
//          NumPy is installed, the merge tests also run the NumPy oracle
//          `research/merge-reference/merge_reference.py` and require the Rust
//          output to be BYTE-IDENTICAL; otherwise that test prints SKIPPED
//          (a skip is never a pass; the run record shows it).
// Outputs: Pass/fail; one `NATIVE {json}` line per measurement for archiving.
// Trust boundary: loopback server on an ephemeral port, scratch folder removed
//          on drop, no secrets. The tests also send hostile inputs (swapped
//          file, wrong digest, traversal path, mismatched shapes).
// Security controls verified here: CWE-345 (a bad merge/train fails the gate,
//          no output kept, no record), CWE-22 (path refusal), CWE-20
//          (architecture mismatch refused), CWE-200 (no local path in any
//          response or record), UNX-SR-24 (confirmation gate), UNX-QA-11
//          (byte-identical repeat).
// Dependencies: nexus_runtime, nexus_ollama (safetensors writer), tokio,
//          reqwest, serde_json, sha2 (all already in the workspace).
// =============================================================================

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use nexus_runtime::native_io::{decode, encode, Dt};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------- fixtures --

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn scratch(label: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("native_{label}_{}", std::process::id()));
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
    /// Roughly normal (sum of 4 uniforms), mean 0.
    fn normal(&mut self) -> f32 {
        let mut s = 0f32;
        for _ in 0..4 {
            s += ((self.next() >> 40) as f32) / 8_388_608.0 - 1.0;
        }
        s * 0.5
    }
}

type Tensor = (String, Dt, Vec<usize>, Vec<f32>);

fn write_st(path: &Path, tensors: &[Tensor]) {
    let owned: Vec<(String, &'static str, Vec<usize>, Vec<u8>)> = tensors
        .iter()
        .map(|(n, d, s, v)| (n.clone(), d.name(), s.clone(), encode(*d, v)))
        .collect();
    let borrowed: Vec<(&str, &str, Vec<usize>, Vec<u8>)> = owned
        .iter()
        .map(|(n, d, s, b)| (n.as_str(), *d, s.clone(), b.clone()))
        .collect();
    nexus_ollama::synth::write_safetensors_file(path, &BTreeMap::new(), &borrowed).unwrap();
}

fn rand_tensors(seed: u64, dt: Dt) -> Vec<Tensor> {
    let mut r = Rng(seed);
    let mk = |r: &mut Rng, name: &str, shape: Vec<usize>, dt: Dt| -> Tensor {
        let n: usize = shape.iter().product();
        (
            name.to_string(),
            dt,
            shape,
            (0..n).map(|_| r.normal()).collect(),
        )
    };
    vec![
        mk(&mut r, "model.embed_tokens.weight", vec![40, 24], dt),
        mk(
            &mut r,
            "model.layers.0.self_attn.q_proj.weight",
            vec![24, 24],
            dt,
        ),
        mk(
            &mut r,
            "model.layers.0.mlp.up_proj.weight",
            vec![48, 24],
            dt,
        ),
        mk(
            &mut r,
            "model.layers.0.input_layernorm.weight",
            vec![24],
            dt,
        ),
        mk(&mut r, "model.norm.weight", vec![24], Dt::F32),
    ]
}

/// `b = a + noise` (a fine-tune of `a`).
fn perturb(a: &[Tensor], seed: u64, mag: f32) -> Vec<Tensor> {
    let mut r = Rng(seed);
    a.iter()
        .map(|(n, d, s, v)| {
            let w: Vec<f32> = v
                .iter()
                .map(|x| decode(*d, &encode(*d, &[x + mag * r.normal()]))[0])
                .collect();
            (n.clone(), *d, s.clone(), w)
        })
        .collect()
}

fn sha256_hex(p: &Path) -> String {
    format!("{:x}", Sha256::digest(fs::read(p).unwrap()))
}

fn recipe() -> String {
    "e".repeat(64)
}

// ------------------------------------------------------------------ server --

struct Live {
    base: String,
    client: reqwest::Client,
    models: PathBuf,
    _server: tokio::task::JoinHandle<()>,
}

async fn live(models: &Path) -> Live {
    fs::create_dir_all(models).unwrap();
    let state = Arc::new(RuntimeAppState::with_persistence(models, Some(512), None));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Live {
        base: format!("http://{addr}"),
        client: nexus_tls::http_client(),
        models: models.to_path_buf(),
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
    async fn get(&self, path: &str) -> (u16, Value) {
        let r = self
            .client
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, r.json().await.unwrap_or(Value::Null))
    }
    /// Waits for a terminal job state and returns the record.
    async fn wait(&self, id: &str) -> Value {
        for _ in 0..18000 {
            let (_, j) = self.get(&format!("/v1/nexus/jobs/{id}")).await;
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
    /// Submits a native job and waits; returns (record, result.json or Null).
    async fn native(&self, job: Value, digests: Vec<String>, name: &str) -> (Value, Value) {
        let (s, j) = self
            .post(
                "/v1/nexus/jobs/native",
                json!({"job": job, "recipe_blob_sha256": recipe(), "input_digests": digests,
                       "output_name": name, "confirmed": true}),
            )
            .await;
        assert_eq!(s, 202, "submit refused: {j}");
        let id = j["job"]["id"].as_str().unwrap().to_string();
        let rec = self.wait(&id).await;
        let (_, res) = self.get(&format!("/v1/nexus/jobs/{id}/result")).await;
        (rec, res)
    }
    fn out_file(&self, id: &str, name: &str, ext: &str) -> PathBuf {
        self.models
            .join("production-jobs")
            .join(id)
            .join(format!("{name}.{ext}"))
    }
}

fn assert_no_paths(v: &Value, scratch: &Path) {
    let text = v.to_string();
    assert!(
        !text.contains(&scratch.to_string_lossy().to_string()),
        "a local path leaked: {text}"
    );
}

// -------------------------------------------------- NumPy oracle (optional) --

fn numpy_ok() -> bool {
    Command::new("python3")
        .args(["-I", "-c", "import numpy"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn reference(method: &str, a: &Path, b: &Path, base: Option<&Path>, out: &Path, extra: &[&str]) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/merge-reference/merge_reference.py");
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(script).arg(method).arg(a).arg(b).arg(out);
    if let Some(b) = base {
        cmd.arg("--base").arg(b);
    }
    cmd.args(extra);
    let o = cmd.output().unwrap();
    assert!(
        o.status.success(),
        "reference failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Runs the native merge through the route; returns (record, result).
async fn native_merge(
    lv: &Live,
    method: &str,
    a: &Path,
    b: &Path,
    base: Option<&Path>,
    extra: Value,
    name: &str,
) -> (Value, Value) {
    let mut paths = vec![
        a.to_string_lossy().to_string(),
        b.to_string_lossy().to_string(),
    ];
    let mut digests = vec![sha256_hex(a), sha256_hex(b)];
    if let Some(p) = base {
        paths.push(p.to_string_lossy().to_string());
        digests.push(sha256_hex(p));
    }
    let mut work = json!({"op": "merge", "method": method, "input_paths": paths});
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        work[k] = v;
    }
    lv.native(json!({"work": work}), digests, name).await
}

// ------------------------------------------------------------------- tests --

/// The headline correctness test: every method's Rust output is byte-identical
/// to the NumPy oracle's, for F32 and BF16 checkpoints.
#[tokio::test]
async fn merge_is_byte_identical_to_the_numpy_reference() {
    if !numpy_ok() {
        println!("SKIPPED: python3 with numpy is not available; the byte-parity test did not run");
        return;
    }
    let sc = scratch("parity");
    let lv = live(&sc.0.join("models")).await;
    for dt in [Dt::F32, Dt::Bf16] {
        let tag = dt.name();
        let base = rand_tensors(11, dt);
        // Fine-tunes of the base: small perturbations (cosine ~ 0.99).
        let a = perturb(&base, 21, 0.15);
        let b = perturb(&base, 22, 0.15);
        let (pb, pa, pbb) = (
            sc.0.join(format!("base_{tag}.safetensors")),
            sc.0.join(format!("a_{tag}.safetensors")),
            sc.0.join(format!("b_{tag}.safetensors")),
        );
        write_st(&pb, &base);
        write_st(&pa, &a);
        write_st(&pbb, &b);
        let cases: Vec<(&str, Value, Vec<&str>, bool)> = vec![
            ("linear", json!({"t": 0.3}), vec!["--t", "0.3"], false),
            ("slerp", json!({"t": 0.5}), vec!["--t", "0.5"], false),
            (
                "ties",
                json!({"t": 0.5, "density": 0.5}),
                vec!["--t", "0.5", "--density", "0.5"],
                true,
            ),
            (
                "ties",
                json!({"t": 0.4, "density": 0.25}),
                vec!["--t", "0.4", "--density", "0.25"],
                true,
            ),
            (
                "dare",
                json!({"t": 0.5, "drop": 0.3, "seed": 7}),
                vec!["--t", "0.5", "--drop", "0.3", "--seed", "7"],
                true,
            ),
            (
                "dare",
                json!({"t": 0.7, "drop": 0.5, "seed": 123456789}),
                vec!["--t", "0.7", "--drop", "0.5", "--seed", "123456789"],
                true,
            ),
        ];
        for (i, (method, extra, refargs, needs_base)) in cases.iter().enumerate() {
            let name = format!("m_{tag}_{method}_{i}");
            let (rec, res) = native_merge(
                &lv,
                method,
                &pa,
                &pbb,
                if *needs_base { Some(&pb) } else { None },
                extra.clone(),
                &name,
            )
            .await;
            assert_eq!(rec["state"], "completed", "{method}/{tag}: {rec} {res}");
            let out = lv.out_file(rec["id"].as_str().unwrap(), &name, "safetensors");
            let want = sc.0.join(format!("ref_{name}.safetensors"));
            reference(
                method,
                &pa,
                &pbb,
                if *needs_base { Some(&pb) } else { None },
                &want,
                refargs,
            );
            let (got_sha, want_sha) = (sha256_hex(&out), sha256_hex(&want));
            println!(
                "NATIVE {}",
                json!({"test": "numpy-parity", "dtype": tag, "method": method, "case": i, "rust": got_sha, "numpy": want_sha, "equal": got_sha == want_sha})
            );
            assert_eq!(
                got_sha, want_sha,
                "{method} {tag} case {i}: Rust output differs from the NumPy reference"
            );
            assert_eq!(res["output"]["sha256"], json!(got_sha));
            assert_no_paths(&res, &sc.0);
        }
    }
}

#[tokio::test]
async fn good_merge_passes_with_measured_scores_and_a_record() {
    let sc = scratch("good");
    let lv = live(&sc.0.join("models")).await;
    let base = rand_tensors(1, Dt::Bf16);
    let (pa, pb) = (sc.0.join("a.safetensors"), sc.0.join("b.safetensors"));
    write_st(&pa, &perturb(&base, 2, 0.1));
    write_st(&pb, &perturb(&base, 3, 0.1));
    let (rec, res) = native_merge(&lv, "linear", &pa, &pb, None, json!({"t": 0.5}), "good").await;
    assert_eq!(rec["state"], "completed", "{rec} {res}");
    let cos = res["report"]["mean_cosine_to_a"].as_f64().unwrap();
    assert!(cos > 0.95 && cos < 1.0, "cosine {cos}");
    // The record carries the measured number, not a constant.
    let score = res["production_record"]["evaluation_summary"]["output_score"]
        .as_f64()
        .unwrap();
    let want = res["report"]["mean_cosine_to_a"]
        .as_f64()
        .unwrap()
        .min(res["report"]["mean_cosine_to_b"].as_f64().unwrap());
    assert!((score - want).abs() < 1e-12, "{score} vs {want}");
    assert_ne!(score, 0.97);
    let out = lv.out_file(rec["id"].as_str().unwrap(), "good", "safetensors");
    assert_eq!(
        res["production_record"]["output_component_sha256"],
        json!(sha256_hex(&out))
    );
    assert_eq!(res["production_record"]["tool"]["id"], "nexus-native");
    assert_no_paths(&res, &sc.0);
    assert_no_paths(&rec, &sc.0);
}

#[tokio::test]
async fn merge_endpoints_equal_the_parents() {
    let sc = scratch("endpoints");
    let lv = live(&sc.0.join("models")).await;
    let base = rand_tensors(5, Dt::F32);
    let (pa, pb) = (sc.0.join("a.safetensors"), sc.0.join("b.safetensors"));
    write_st(&pa, &perturb(&base, 6, 0.2));
    write_st(&pb, &perturb(&base, 7, 0.2));
    for (t, parent) in [(0.0, &pa), (1.0, &pb)] {
        let name = format!("t{}", t as u8);
        let (rec, res) = native_merge(&lv, "linear", &pa, &pb, None, json!({"t": t}), &name).await;
        assert_eq!(rec["state"], "completed", "{res}");
        let out = lv.out_file(rec["id"].as_str().unwrap(), &name, "safetensors");
        // Tensor payloads equal the parent's bit for bit (headers differ only in metadata).
        let m = nexus_ollama::SafetensorsModel::open(&out).unwrap();
        let p = nexus_ollama::SafetensorsModel::open(parent).unwrap();
        for info in &p.tensors {
            assert_eq!(
                m.tensor_bytes(m.tensor_info(&info.name).unwrap()).unwrap(),
                p.tensor_bytes(info).unwrap(),
                "{}",
                info.name
            );
        }
    }
}

/// A bad merge (two unrelated random models) must FAIL the gate: the job is
/// failed, no output is kept, no production record exists, the measurements
/// are still reported.
#[tokio::test]
async fn unrelated_models_fail_the_merge_gate() {
    let sc = scratch("bad");
    let lv = live(&sc.0.join("models")).await;
    let (pa, pb) = (sc.0.join("a.safetensors"), sc.0.join("b.safetensors"));
    write_st(&pa, &rand_tensors(100, Dt::F32));
    write_st(&pb, &rand_tensors(200, Dt::F32));
    let (rec, res) = native_merge(&lv, "linear", &pa, &pb, None, json!({"t": 0.5}), "bad").await;
    assert_eq!(rec["state"], "failed", "{rec}");
    assert!(rec["error"].as_str().unwrap().contains("cosine"), "{rec}");
    assert_eq!(res["gate"]["verdict"], "hold");
    assert!(
        res.get("production_record").is_none(),
        "a held output must not get a record"
    );
    let cos = res["report"]["mean_cosine_to_a"].as_f64().unwrap();
    println!(
        "NATIVE {}",
        json!({"test": "bad-merge-gate", "mean_cosine": cos, "verdict": res["gate"]["verdict"]})
    );
    assert!(
        cos < 0.9,
        "unrelated models should be far from each parent, got {cos}"
    );
    assert!(
        !lv.out_file(rec["id"].as_str().unwrap(), "bad", "safetensors")
            .exists(),
        "held output must be removed"
    );
    assert_no_paths(&rec, &sc.0);
}

#[tokio::test]
async fn caller_can_only_tighten_the_gate() {
    let sc = scratch("tight");
    let lv = live(&sc.0.join("models")).await;
    let base = rand_tensors(8, Dt::F32);
    let (pa, pb) = (sc.0.join("a.safetensors"), sc.0.join("b.safetensors"));
    write_st(&pa, &perturb(&base, 9, 0.5));
    write_st(&pb, &perturb(&base, 10, 0.5));
    // Passes at the default; a tighter caller threshold holds it.
    let (rec, _) = native_merge(&lv, "linear", &pa, &pb, None, json!({"t": 0.5}), "loose").await;
    assert_eq!(rec["state"], "completed", "{rec}");
    let (rec, res) = native_merge(
        &lv,
        "linear",
        &pa,
        &pb,
        None,
        json!({"t": 0.5, "min_mean_cosine": 0.999999}),
        "tight",
    )
    .await;
    assert_eq!(rec["state"], "failed");
    assert_eq!(res["gate"]["verdict"], "hold");
}

#[tokio::test]
async fn hostile_and_mismatched_inputs_are_refused() {
    let sc = scratch("hostile");
    let lv = live(&sc.0.join("models")).await;
    let (pa, pb, pc) = (
        sc.0.join("a.safetensors"),
        sc.0.join("b.safetensors"),
        sc.0.join("c.safetensors"),
    );
    write_st(&pa, &rand_tensors(1, Dt::F32));
    write_st(&pb, &rand_tensors(2, Dt::F32));
    // Different architecture: one extra tensor.
    let mut other = rand_tensors(3, Dt::F32);
    other.push((
        "model.extra.weight".into(),
        Dt::F32,
        vec![4, 4],
        vec![0.0; 16],
    ));
    write_st(&pc, &other);
    let digs = |ps: &[&Path]| ps.iter().map(|p| sha256_hex(p)).collect::<Vec<_>>();
    let mk = |paths: Vec<String>| json!({"work": {"op": "merge", "method": "linear", "input_paths": paths}});

    // Unlike architectures: job fails, no output.
    let (rec, _) = lv
        .native(
            mk(vec![
                pa.to_string_lossy().into(),
                pc.to_string_lossy().into(),
            ]),
            digs(&[&pa, &pc]),
            "arch",
        )
        .await;
    assert_eq!(rec["state"], "failed");
    assert!(
        rec["error"]
            .as_str()
            .unwrap()
            .contains("unlike architectures"),
        "{rec}"
    );

    // Wrong declared digest: refused before any compute.
    let (rec, _) = lv
        .native(
            mk(vec![
                pa.to_string_lossy().into(),
                pb.to_string_lossy().into(),
            ]),
            vec![sha256_hex(&pa), "0".repeat(64)],
            "dig",
        )
        .await;
    assert_eq!(rec["state"], "failed");
    assert_eq!(rec["error"], "input-digest-mismatch");

    // Refusals at submit (422): relative path, traversal, wrong extension, missing confirmation, unknown method.
    for (paths, body_confirm) in [
        (
            vec!["rel/a.safetensors".to_string(), pb.to_string_lossy().into()],
            true,
        ),
        (
            vec![
                format!("{}/../a.safetensors", sc.0.display()),
                pb.to_string_lossy().into(),
            ],
            true,
        ),
        (
            vec![
                sc.0.join("nope.safetensors").to_string_lossy().into(),
                pb.to_string_lossy().into(),
            ],
            true,
        ),
        (
            vec![pa.to_string_lossy().into(), pb.to_string_lossy().into()],
            false,
        ),
    ] {
        let (s, j) = lv
            .post("/v1/nexus/jobs/native", json!({"job": mk(paths), "recipe_blob_sha256": recipe(),
                "input_digests": [sha256_hex(&pa), sha256_hex(&pb)], "output_name": "x", "confirmed": body_confirm}))
            .await;
        assert_eq!(s, 422, "{j}");
        assert_no_paths(&j, &sc.0);
    }
    let (s, _) = lv
        .post("/v1/nexus/jobs/native", json!({"job": {"work": {"op": "merge", "method": "evil", "input_paths": [pa, pb]}},
            "recipe_blob_sha256": recipe(), "input_digests": [sha256_hex(&pa), sha256_hex(&pb)], "output_name": "x", "confirmed": true}))
        .await;
    assert_eq!(s, 422);
    // A symlink input is refused.
    #[cfg(unix)]
    {
        let link = sc.0.join("link.safetensors");
        std::os::unix::fs::symlink(&pa, &link).unwrap();
        let (s, _) = lv
            .post("/v1/nexus/jobs/native", json!({"job": mk(vec![link.to_string_lossy().into(), pb.to_string_lossy().into()]),
                "recipe_blob_sha256": recipe(), "input_digests": [sha256_hex(&pa), sha256_hex(&pb)], "output_name": "x", "confirmed": true}))
            .await;
        assert_eq!(s, 422);
    }
}

#[tokio::test]
async fn merge_route_with_the_native_backend_and_mergekit_still_refuses() {
    let sc = scratch("route");
    let lv = live(&sc.0.join("models")).await;
    let base = rand_tensors(4, Dt::F32);
    let (pa, pb) = (sc.0.join("a.safetensors"), sc.0.join("b.safetensors"));
    write_st(&pa, &perturb(&base, 5, 0.1));
    write_st(&pb, &perturb(&base, 6, 0.1));
    let body = |backend: &str| {
        json!({"backend": backend, "method": "slerp", "recipe_blob_sha256": recipe(),
            "input_digests": [sha256_hex(&pa), sha256_hex(&pb)],
            "local_model_paths": [pa.to_string_lossy(), pb.to_string_lossy()],
            "output_name": "viaroute", "confirmed": true, "native": {"t": 0.5}})
    };
    let (s, j) = lv.post("/v1/nexus/jobs/merge", body("nexus-native")).await;
    assert_eq!(s, 202, "{j}");
    let rec = lv.wait(j["job"]["id"].as_str().unwrap()).await;
    assert_eq!(rec["state"], "completed", "{rec}");
    // mergekit is a user-installed external tool: not bundled, so it refuses honestly.
    let (s, j) = lv.post("/v1/nexus/jobs/merge", body("mergekit")).await;
    assert_eq!(s, 202);
    let rec = lv.wait(j["job"]["id"].as_str().unwrap()).await;
    assert_eq!(rec["state"], "failed");
    assert!(rec["error"]
        .as_str()
        .unwrap()
        .contains("no reviewed production backend"));
    // The native merger refuses methods it does not implement instead of approximating them.
    let mut b = body("nexus-native");
    b["method"] = json!("della");
    let (s, _) = lv.post("/v1/nexus/jobs/merge", b).await;
    assert_eq!(s, 422);
}

#[tokio::test]
async fn repeat_merge_is_byte_identical() {
    let sc = scratch("repeat");
    let lv = live(&sc.0.join("models")).await;
    let base = rand_tensors(40, Dt::Bf16);
    let (pb, pa, pc) = (
        sc.0.join("base.safetensors"),
        sc.0.join("a.safetensors"),
        sc.0.join("b.safetensors"),
    );
    write_st(&pb, &base);
    write_st(&pa, &perturb(&base, 41, 0.1));
    write_st(&pc, &perturb(&base, 42, 0.1));
    let mut shas = Vec::new();
    for i in 0..2 {
        let (rec, res) = native_merge(
            &lv,
            "dare",
            &pa,
            &pc,
            Some(&pb),
            json!({"drop": 0.4, "seed": 9}),
            &format!("r{i}"),
        )
        .await;
        assert_eq!(rec["state"], "completed", "{res}");
        shas.push(res["output"]["sha256"].as_str().unwrap().to_string());
    }
    assert_eq!(shas[0], shas[1]);
    // A different seed changes the output.
    let (_, res) = native_merge(
        &lv,
        "dare",
        &pa,
        &pc,
        Some(&pb),
        json!({"drop": 0.4, "seed": 10}),
        "r2",
    )
    .await;
    assert_ne!(res["output"]["sha256"].as_str().unwrap(), shas[0]);
}

#[tokio::test]
async fn cancel_removes_the_job_folder() {
    let sc = scratch("cancel");
    let lv = live(&sc.0.join("models")).await;
    let (pa, pb) = (sc.0.join("a.safetensors"), sc.0.join("b.safetensors"));
    // Larger tensors so the job is still running when the cancel lands.
    let big = |seed| -> Vec<Tensor> {
        let mut r = Rng(seed);
        (0..40)
            .map(|i| {
                (
                    format!("layer.{i}.weight"),
                    Dt::F32,
                    vec![256, 256],
                    (0..65536).map(|_| r.normal()).collect(),
                )
            })
            .collect()
    };
    write_st(&pa, &big(1));
    write_st(&pb, &big(2));
    let (s, j) = lv
        .post("/v1/nexus/jobs/native", json!({"job": {"work": {"op": "merge", "method": "slerp", "input_paths": [pa.to_string_lossy(), pb.to_string_lossy()]}},
            "recipe_blob_sha256": recipe(), "input_digests": [sha256_hex(&pa), sha256_hex(&pb)], "output_name": "c", "confirmed": true}))
        .await;
    assert_eq!(s, 202);
    let id = j["job"]["id"].as_str().unwrap().to_string();
    let (cs, _) = lv
        .post(&format!("/v1/nexus/jobs/{id}/cancel"), json!({}))
        .await;
    assert!(cs == 200 || cs == 202, "cancel status {cs}");
    let rec = lv.wait(&id).await;
    // Either the cancel won (folder removed) or the tiny job finished first; never a half state.
    if rec["state"] == "cancelled" {
        assert!(
            !lv.models.join("production-jobs").join(&id).exists(),
            "cancelled job left its folder"
        );
    } else {
        assert_eq!(
            rec["state"], "failed",
            "a finished job here can only be a gate verdict: {rec}"
        );
    }
}

// ------------------------------------------------------------------- LoRA --

#[tokio::test]
async fn lora_merge_equals_the_exact_result_and_rejects_bad_adapters() {
    let sc = scratch("lora");
    let lv = live(&sc.0.join("models")).await;
    let (out_d, in_d, rank, alpha) = (24usize, 24usize, 4usize, 8.0f32);
    for dt in [Dt::F32, Dt::Bf16, Dt::F16] {
        let base = rand_tensors(50, dt);
        let mut r = Rng(51);
        let a: Vec<f32> = (0..rank * in_d).map(|_| r.normal() * 0.3).collect();
        let b: Vec<f32> = (0..out_d * rank).map(|_| r.normal() * 0.3).collect();
        let (pb, pad) = (
            sc.0.join(format!("base_{}.safetensors", dt.name())),
            sc.0.join(format!("ad_{}.safetensors", dt.name())),
        );
        write_st(&pb, &base);
        write_st(
            &pad,
            &[
                (
                    "base_model.model.model.layers.0.self_attn.q_proj.lora_A.weight".into(),
                    Dt::F32,
                    vec![rank, in_d],
                    a.clone(),
                ),
                (
                    "base_model.model.model.layers.0.self_attn.q_proj.lora_B.weight".into(),
                    Dt::F32,
                    vec![out_d, rank],
                    b.clone(),
                ),
            ],
        );
        let name = format!("lm_{}", dt.name());
        let (rec, res) = lv
            .native(
                json!({"work": {"op": "lora-merge", "base_path": pb, "adapter_path": pad, "alpha": alpha}}),
                vec![sha256_hex(&pb), sha256_hex(&pad)],
                &name,
            )
            .await;
        assert_eq!(rec["state"], "completed", "{dt:?}: {rec} {res}");
        assert_eq!(res["report"]["merged_tensors"], 1);
        // Independent f64 check of W + (alpha/r) B A against the written tensor.
        let out = lv.out_file(rec["id"].as_str().unwrap(), &name, "safetensors");
        let m = nexus_ollama::SafetensorsModel::open(&out).unwrap();
        let got = m
            .read_tensor_f32("model.layers.0.self_attn.q_proj.weight")
            .unwrap();
        let w = &base[1].3;
        let w = decode(dt, &encode(dt, w));
        let mut worst = 0f64;
        for i in 0..out_d {
            for j in 0..in_d {
                let mut acc = 0f64;
                for k in 0..rank {
                    acc += b[i * rank + k] as f64 * a[k * in_d + j] as f64;
                }
                let exact = w[i * in_d + j] as f64 + (alpha as f64 / rank as f64) * acc;
                worst = worst.max((got[i * in_d + j] as f64 - exact).abs());
            }
        }
        let tol = match dt {
            Dt::F32 => 1e-6,
            Dt::F16 => 5e-3,
            Dt::Bf16 => 4e-2,
        };
        println!(
            "NATIVE {}",
            json!({"test": "lora-merge", "dtype": dt.name(), "max_abs_error": worst, "mean_cosine_to_exact": res["report"]["mean_cosine_to_exact"]})
        );
        assert!(worst < tol, "{dt:?}: max abs error {worst}");
        assert!(
            res["report"]["mean_delta_ratio"].as_f64().unwrap() > 0.01,
            "the adapter must change the weights"
        );
        // Untouched tensors are bit-identical to the base.
        let src = nexus_ollama::SafetensorsModel::open(&pb).unwrap();
        let bytes_of = |mm: &nexus_ollama::SafetensorsModel, n: &str| {
            mm.tensor_bytes(mm.tensor_info(n).unwrap())
                .unwrap()
                .to_vec()
        };
        assert_eq!(
            bytes_of(&m, "model.embed_tokens.weight"),
            bytes_of(&src, "model.embed_tokens.weight")
        );
    }

    // Adapters that do not fit are refused, not half-applied.
    let base = rand_tensors(50, Dt::F32);
    let pb = sc.0.join("base_bad.safetensors");
    write_st(&pb, &base);
    let bad_cases: Vec<(&str, Vec<Tensor>)> = vec![
        (
            "unknown module",
            vec![
                (
                    "base_model.model.model.nope.lora_A.weight".into(),
                    Dt::F32,
                    vec![2, 24],
                    vec![0.1; 48],
                ),
                (
                    "base_model.model.model.nope.lora_B.weight".into(),
                    Dt::F32,
                    vec![24, 2],
                    vec![0.1; 48],
                ),
            ],
        ),
        (
            "missing B half",
            vec![(
                "base_model.model.model.layers.0.self_attn.q_proj.lora_A.weight".into(),
                Dt::F32,
                vec![2, 24],
                vec![0.1; 48],
            )],
        ),
        (
            "wrong shape",
            vec![
                (
                    "base_model.model.model.layers.0.self_attn.q_proj.lora_A.weight".into(),
                    Dt::F32,
                    vec![2, 7],
                    vec![0.1; 14],
                ),
                (
                    "base_model.model.model.layers.0.self_attn.q_proj.lora_B.weight".into(),
                    Dt::F32,
                    vec![24, 2],
                    vec![0.1; 48],
                ),
            ],
        ),
        (
            "foreign tensor",
            vec![("something.else".into(), Dt::F32, vec![2], vec![0.1; 2])],
        ),
    ];
    for (i, (label, tensors)) in bad_cases.iter().enumerate() {
        let pad = sc.0.join(format!("bad_{i}.safetensors"));
        write_st(&pad, tensors);
        let (rec, res) = lv
            .native(
                json!({"work": {"op": "lora-merge", "base_path": pb, "adapter_path": pad, "alpha": 8.0}}),
                vec![sha256_hex(&pb), sha256_hex(&pad)],
                &format!("badlora{i}"),
            )
            .await;
        assert_eq!(rec["state"], "failed", "{label}: {rec}");
        assert!(
            res.is_null() || res.get("production_record").is_none(),
            "{label}"
        );
        assert!(
            !lv.out_file(
                rec["id"].as_str().unwrap(),
                &format!("badlora{i}"),
                "safetensors"
            )
            .exists(),
            "{label}: output kept"
        );
    }
}

// ------------------------------------------------------- train / fine-tune --

/// Gaussian blobs: `classes` clusters in `dim` dimensions; `relabel` rotates the label
/// of every cluster (a task shift that hurts a model trained on `relabel = 0`).
fn write_blobs(path: &Path, rows: usize, dim: usize, classes: usize, seed: u64, relabel: usize) {
    let mut r = Rng(seed);
    let centers: Vec<Vec<f32>> = (0..classes)
        .map(|c| {
            (0..dim)
                .map(|d| if d % classes == c { 2.0 } else { 0.0 })
                .collect()
        })
        .collect();
    let mut out = String::new();
    for i in 0..rows {
        let c = i % classes;
        let x: Vec<f32> = centers[c].iter().map(|m| m + 0.8 * r.normal()).collect();
        out.push_str(&json!({"x": x, "y": (c + relabel) % classes}).to_string());
        out.push('\n');
    }
    fs::write(path, out).unwrap();
}

#[tokio::test]
async fn train_finetune_and_lora_merge_work_end_to_end() {
    let sc = scratch("train");
    let lv = live(&sc.0.join("models")).await;
    let (d1, d2) = (sc.0.join("blobs1.jsonl"), sc.0.join("blobs2.jsonl"));
    write_blobs(&d1, 400, 8, 3, 1, 0);
    write_blobs(&d2, 300, 8, 3, 2, 1);
    let work = json!({"op": "train", "dataset_path": d1, "hidden": 16, "epochs": 25, "lr": 0.05, "batch": 16, "seed": 3});
    let (rec, res) = lv
        .native(json!({"work": work.clone()}), vec![sha256_hex(&d1)], "mlp")
        .await;
    assert_eq!(rec["state"], "completed", "{rec} {res}");
    let r = &res["report"];
    println!("NATIVE {}", json!({"test": "train", "report": r}));
    assert!(r["val_loss_after"].as_f64().unwrap() < r["val_loss_before"].as_f64().unwrap());
    assert!(
        r["val_accuracy_after"].as_f64().unwrap() > 0.9,
        "blobs are separable: {r}"
    );
    assert!(
        r["val_accuracy_after"].as_f64().unwrap() > r["baseline_accuracy"].as_f64().unwrap() + 0.3
    );
    assert_eq!(res["production_record"]["job_kind"], "train");
    let model = lv.out_file(rec["id"].as_str().unwrap(), "mlp", "safetensors");

    // Deterministic: a second run gives the same bytes.
    let (_, res2) = lv
        .native(json!({"work": work}), vec![sha256_hex(&d1)], "mlp2")
        .await;
    assert_eq!(res2["output"]["sha256"], res["output"]["sha256"]);

    // LoRA fine-tune of the trained model on shifted data.
    let ft = json!({"op": "fine-tune", "base_path": model, "dataset_path": d2, "rank": 4, "alpha": 8.0, "epochs": 25, "lr": 0.05, "batch": 16, "seed": 5});
    let (rec2, res3) = lv
        .native(
            json!({"work": ft}),
            vec![sha256_hex(&model), sha256_hex(&d2)],
            "adapter",
        )
        .await;
    assert_eq!(rec2["state"], "completed", "{rec2} {res3}");
    let fr = &res3["report"];
    println!("NATIVE {}", json!({"test": "fine-tune", "report": fr}));
    assert!(fr["val_loss_after"].as_f64().unwrap() < fr["val_loss_before"].as_f64().unwrap());
    // The shifted data genuinely hurts the frozen base, and the adapter repairs it.
    assert!(
        fr["val_accuracy_after"].as_f64().unwrap()
            > fr["val_accuracy_before"].as_f64().unwrap() + 0.05,
        "{fr}"
    );
    assert_eq!(res3["production_record"]["job_kind"], "fine-tune");
    let adapter = lv.out_file(rec2["id"].as_str().unwrap(), "adapter", "safetensors");

    // Fold the adapter into the model: the merged model must behave like model+adapter.
    let lm = json!({"op": "lora-merge", "base_path": model, "adapter_path": adapter, "alpha": 8.0});
    let (rec3, res4) = lv
        .native(
            json!({"work": lm}),
            vec![sha256_hex(&model), sha256_hex(&adapter)],
            "merged",
        )
        .await;
    assert_eq!(rec3["state"], "completed", "{rec3} {res4}");
    assert_eq!(res4["report"]["merged_tensors"], 2);
    let merged = lv.out_file(rec3["id"].as_str().unwrap(), "merged", "safetensors");
    let (loss, acc) = nexus_runtime::train_native::evaluate_mlp_file(&merged, &d2).unwrap();
    println!(
        "NATIVE {}",
        json!({"test": "merged-equals-adapter", "merged_loss": loss, "adapter_loss": fr["val_loss_after"], "merged_acc": acc, "adapter_acc": fr["val_accuracy_after"]})
    );
    assert!(
        (loss - fr["val_loss_after"].as_f64().unwrap()).abs() < 1e-4,
        "merged loss {loss} vs adapter {}",
        fr["val_loss_after"]
    );
    assert!((acc - fr["val_accuracy_after"].as_f64().unwrap()).abs() < 1e-9);
    assert_no_paths(&res, &sc.0);
    assert_no_paths(&res3, &sc.0);
}

#[tokio::test]
async fn bad_datasets_and_bounds_are_refused() {
    let sc = scratch("traindata");
    let lv = live(&sc.0.join("models")).await;
    let write = |name: &str, body: &str| -> PathBuf {
        let p = sc.0.join(name);
        fs::write(&p, body).unwrap();
        p
    };
    let cases = vec![
        (
            "ragged",
            write(
                "ragged.jsonl",
                &"{\"x\":[1,2],\"y\":0}\n{\"x\":[1],\"y\":1}\n".repeat(6),
            ),
        ),
        (
            "too few rows",
            write(
                "few.jsonl",
                "{\"x\":[1,2],\"y\":0}\n{\"x\":[1,2],\"y\":1}\n",
            ),
        ),
        (
            "one class",
            write("one.jsonl", &"{\"x\":[1,2],\"y\":0}\n".repeat(20)),
        ),
        ("not json", write("junk.jsonl", &"hello\n".repeat(20))),
        (
            "non numeric",
            write("nn.jsonl", &"{\"x\":[\"a\",2],\"y\":0}\n".repeat(20)),
        ),
    ];
    for (label, p) in &cases {
        let (rec, res) = lv
            .native(
                json!({"work": {"op": "train", "dataset_path": p}}),
                vec![sha256_hex(p)],
                "bad",
            )
            .await;
        assert_eq!(rec["state"], "failed", "{label}: {rec}");
        assert!(res.is_null() || res.get("production_record").is_none());
    }
    // Hyper-parameters out of range are refused at submit.
    let ok = write(
        "ok.jsonl",
        &(0..20)
            .map(|i| format!("{{\"x\":[{i},1],\"y\":{}}}\n", i % 2))
            .collect::<String>(),
    );
    for work in [
        json!({"op": "train", "dataset_path": ok, "epochs": 0}),
        json!({"op": "train", "dataset_path": ok, "lr": 99.0}),
        json!({"op": "train", "dataset_path": ok, "hidden": 100000}),
        json!({"op": "train", "dataset_path": ok, "batch": 0}),
    ] {
        let (s, _) = lv
            .post(
                "/v1/nexus/jobs/native",
                json!({"job": {"work": work}, "recipe_blob_sha256": recipe(),
                "input_digests": [sha256_hex(&ok)], "output_name": "x", "confirmed": true}),
            )
            .await;
        assert_eq!(s, 422);
    }
}

// ---------------------------------------------------------------- quantise --

/// A tiny Llama-style checkpoint with a config.json, so the compiler accepts it.
fn write_llama(dir: &Path, seed: u64) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let (vocab, hidden, inter, layers, heads) = (64usize, 64usize, 128usize, 2usize, 4usize);
    let mut r = Rng(seed);
    let mut t: Vec<Tensor> = Vec::new();
    let mut mk = |name: String, shape: Vec<usize>| {
        let n: usize = shape.iter().product();
        t.push((
            name,
            Dt::F32,
            shape,
            (0..n).map(|_| r.normal() * 0.05).collect(),
        ));
    };
    mk("model.embed_tokens.weight".into(), vec![vocab, hidden]);
    for l in 0..layers {
        for p in ["q_proj", "k_proj", "v_proj", "o_proj"] {
            mk(
                format!("model.layers.{l}.self_attn.{p}.weight"),
                vec![hidden, hidden],
            );
        }
        mk(
            format!("model.layers.{l}.mlp.gate_proj.weight"),
            vec![inter, hidden],
        );
        mk(
            format!("model.layers.{l}.mlp.up_proj.weight"),
            vec![inter, hidden],
        );
        mk(
            format!("model.layers.{l}.mlp.down_proj.weight"),
            vec![hidden, inter],
        );
        mk(
            format!("model.layers.{l}.input_layernorm.weight"),
            vec![hidden],
        );
        mk(
            format!("model.layers.{l}.post_attention_layernorm.weight"),
            vec![hidden],
        );
    }
    mk("model.norm.weight".into(), vec![hidden]);
    mk("lm_head.weight".into(), vec![vocab, hidden]);
    let p = dir.join("model.safetensors");
    write_st(&p, &t);
    fs::write(
        dir.join("config.json"),
        json!({"architectures": ["LlamaForCausalLM"], "model_type": "llama", "vocab_size": vocab, "hidden_size": hidden,
               "intermediate_size": inter, "num_hidden_layers": layers, "num_attention_heads": heads,
               "num_key_value_heads": heads, "max_position_embeddings": 128, "rms_norm_eps": 1e-5,
               "rope_theta": 10000.0, "tie_word_embeddings": false}).to_string(),
    )
    .unwrap();
    p
}

#[tokio::test]
async fn quantise_policies_are_measured_gated_and_recorded() {
    let sc = scratch("quant");
    let lv = live(&sc.0.join("models")).await;
    let src = write_llama(&sc.0.join("llama"), 77);
    let dig = sha256_hex(&src);
    let mut means = BTreeMap::new();
    for policy in ["f16", "q8_0", "q4_0"] {
        let (rec, res) = lv
            .native(
                json!({"work": {"op": "quantize", "source_path": src, "policy": policy}}),
                vec![dig.clone()],
                &format!("q_{policy}"),
            )
            .await;
        assert_eq!(rec["state"], "completed", "{policy}: {rec} {res}");
        let mean = res["report"]["mean_cosine"].as_f64().unwrap();
        println!(
            "NATIVE {}",
            json!({"test": "quantise", "policy": policy, "mean_cosine": mean, "ratio": res["report"]["compression_ratio"], "verdict": res["report"]["gate_verdict"]})
        );
        means.insert(policy, mean);
        let out = lv.out_file(rec["id"].as_str().unwrap(), &format!("q_{policy}"), "nexus");
        assert!(out.exists());
        assert_eq!(
            res["production_record"]["output_component_sha256"],
            json!(sha256_hex(&out))
        );
        assert_ne!(
            res["production_record"]["evaluation_summary"]["output_score"]
                .as_f64()
                .unwrap(),
            0.987
        );
        assert_no_paths(&res, &sc.0);
    }
    assert!(means["f16"] > 0.99999);
    assert!(means["q8_0"] > 0.9995, "q8_0 {}", means["q8_0"]);
    assert!(means["q4_0"] > 0.98, "q4_0 {}", means["q4_0"]);
    assert!(
        means["f16"] >= means["q8_0"] && means["q8_0"] > means["q4_0"],
        "{means:?}"
    );

    // The gate holds a below-threshold result: ternary-all of random weights, and a caller-tightened q4_0.
    let (rec, res) = lv
        .native(
            json!({"work": {"op": "quantize", "source_path": src, "policy": "ternary-all"}}),
            vec![dig.clone()],
            "q_tern",
        )
        .await;
    assert_eq!(rec["state"], "failed", "{rec}");
    assert_eq!(res["gate"]["verdict"], "hold");
    assert!(res.get("production_record").is_none());
    assert!(!lv
        .out_file(rec["id"].as_str().unwrap(), "q_tern", "nexus")
        .exists());
    let (rec, _) = lv.native(json!({"work": {"op": "quantize", "source_path": src, "policy": "q4_0", "min_mean_cosine": 0.99999}}), vec![dig.clone()], "q_tight").await;
    assert_eq!(rec["state"], "failed");
    // Explicit acceptance commits it and records the acceptance.
    let (rec, res) = lv.native(json!({"work": {"op": "quantize", "source_path": src, "policy": "q4_0", "min_mean_cosine": 0.99999, "accept_low_fidelity": true}}), vec![dig.clone()], "q_acc").await;
    assert_eq!(rec["state"], "completed", "{rec} {res}");
    assert_eq!(res["report"]["gate_verdict"], "hold-accepted");
    assert_eq!(
        res["production_record"]["evaluation_summary"]["user_accepted_below_threshold"],
        true
    );

    // Bad policy refused at submit; reproducible bytes.
    let (s, _) = lv
        .post("/v1/nexus/jobs/native", json!({"job": {"work": {"op": "quantize", "source_path": src, "policy": "q2_k"}}, "recipe_blob_sha256": recipe(),
            "input_digests": [dig.clone()], "output_name": "x", "confirmed": true}))
        .await;
    assert_eq!(s, 422);
    let (_, a) = lv
        .native(
            json!({"work": {"op": "quantize", "source_path": src, "policy": "q8_0"}}),
            vec![dig.clone()],
            "rep_a",
        )
        .await;
    let (_, b) = lv
        .native(
            json!({"work": {"op": "quantize", "source_path": src, "policy": "q8_0"}}),
            vec![dig],
            "rep_b",
        )
        .await;
    assert_eq!(a["output"]["sha256"], b["output"]["sha256"]);

    // Same job through the quant-convert route's native path.
    let (s, j) = lv
        .post(
            "/v1/nexus/jobs/quant-convert",
            json!({"backend": "nexus-ollama", "kind": "quantise", "source_digest": sha256_hex(&src),
            "recipe_blob_sha256": recipe(), "output_name": "viaq", "confirmed": true,
            "native": {"local_source_path": src, "policy": "q8_0"}}),
        )
        .await;
    assert_eq!(s, 202, "{j}");
    let rec = lv.wait(j["job"]["id"].as_str().unwrap()).await;
    assert_eq!(rec["state"], "completed", "{rec}");
}

// ------------------------------------------------- real SmolLM2 (optional) --

fn models_root() -> PathBuf {
    if let Ok(p) = std::env::var("NEXUS_REAL_MODELS") {
        return PathBuf::from(p);
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".cache/nexus-real-models")
}

/// Real-checkpoint run: merges of SmolLM2-135M and SmolLM2-135M-Instruct are
/// byte-identical to the NumPy oracle, and the quantiser reproduces the
/// fidelity numbers W3 measured with `nexus-ollama compile`. Skips (printing
/// SKIPPED, never counted as a pass) when the models are not on disk.
#[tokio::test]
async fn real_smollm2_merge_and_quantise_match_the_references() {
    let inst = models_root().join("smollm2-135m-instruct/model.safetensors");
    let base = models_root().join("smollm2-135m/model.safetensors");
    if !inst.exists() || !base.exists() || !numpy_ok() {
        println!("SKIPPED: real SmolLM2 checkpoints or numpy not available (scripts/real/fetch_models.py)");
        return;
    }
    let sc = scratch("realsmol");
    let lv = live(&sc.0.join("models")).await;
    let (d_base, d_inst) = (sha256_hex(&base), sha256_hex(&inst));
    println!(
        "NATIVE {}",
        json!({"test": "real-inputs", "base_sha256": d_base, "instruct_sha256": d_inst})
    );

    let cases: Vec<(&str, Value, Vec<&str>, bool)> = vec![
        ("linear", json!({"t": 0.5}), vec!["--t", "0.5"], false),
        ("slerp", json!({"t": 0.5}), vec!["--t", "0.5"], false),
        (
            "ties",
            json!({"t": 0.5, "density": 0.5}),
            vec!["--t", "0.5", "--density", "0.5"],
            true,
        ),
        (
            "dare",
            json!({"t": 0.5, "drop": 0.3, "seed": 1}),
            vec!["--t", "0.5", "--drop", "0.3", "--seed", "1"],
            true,
        ),
    ];
    for (i, (method, extra, refargs, needs_base)) in cases.iter().enumerate() {
        let name = format!("real_{method}");
        let t0 = std::time::Instant::now();
        let (rec, res) = native_merge(
            &lv,
            method,
            &base,
            &inst,
            if *needs_base { Some(&base) } else { None },
            extra.clone(),
            &name,
        )
        .await;
        let secs = t0.elapsed().as_secs_f64();
        assert_eq!(rec["state"], "completed", "{method}: {rec} {res}");
        let out = lv.out_file(rec["id"].as_str().unwrap(), &name, "safetensors");
        let want = sc.0.join(format!("ref_{name}.safetensors"));
        reference(
            method,
            &base,
            &inst,
            if *needs_base { Some(&base) } else { None },
            &want,
            refargs,
        );
        let (g, w) = (sha256_hex(&out), sha256_hex(&want));
        println!(
            "NATIVE {}",
            json!({"test": "real-merge", "method": method, "seconds": secs, "mean_cosine_to_base": res["report"]["mean_cosine_to_a"],
            "mean_cosine_to_instruct": res["report"]["mean_cosine_to_b"], "rust": g, "numpy": w, "equal": g == w, "case": i})
        );
        assert_eq!(
            g, w,
            "{method}: real-model merge differs from the NumPy reference"
        );
        let _ = fs::remove_file(&want);
        let _ = fs::remove_file(&out);
    }

    // Quantisation of the instruct model against W3's measured numbers
    // (RR-W3-010..013), which were an independent read-back of every 2-D
    // tensor of the compiled file against the source. Repeat that exact
    // measurement on the file the job wrote.
    let expect = [
        ("f16", 1.000000, true),
        ("q8_0", 0.999984, true),
        ("q4_0", 0.996017, true),
        ("ternary-hybrid", 0.879274, false),
    ];
    for (policy, w3, passes) in expect {
        let name = format!("real_q_{policy}");
        let mut work = json!({"op": "quantize", "source_path": inst, "policy": policy});
        let (rec, res) = lv
            .native(json!({"work": work.clone()}), vec![d_inst.clone()], &name)
            .await;
        println!(
            "NATIVE {}",
            json!({"test": "real-quantise", "policy": policy, "manifest_mean_cosine": res["report"]["mean_cosine"], "state": rec["state"], "gate": res["gate"]["verdict"]})
        );
        if passes {
            assert_eq!(rec["state"], "completed", "{policy}: {rec} {res}");
        } else {
            // Post-training ternary is below its gate: the job must be held, not committed.
            assert_eq!(rec["state"], "failed", "{policy}: {rec}");
            assert_eq!(res["gate"]["verdict"], "hold");
            assert!(res.get("production_record").is_none());
            assert!(!lv
                .out_file(rec["id"].as_str().unwrap(), &name, "nexus")
                .exists());
            // Accept the hold explicitly to obtain a file to measure.
            work["accept_low_fidelity"] = json!(true);
            let (rec2, _) = lv
                .native(
                    json!({"work": work}),
                    vec![d_inst.clone()],
                    &format!("{name}_acc"),
                )
                .await;
            assert_eq!(rec2["state"], "completed", "{rec2}");
            let out = lv.out_file(
                rec2["id"].as_str().unwrap(),
                &format!("{name}_acc"),
                "nexus",
            );
            let got = readback_mean_cosine(&inst, &out);
            println!(
                "NATIVE {}",
                json!({"test": "real-quantise-readback", "policy": policy, "mean_cosine_2d": got, "w3_measured": w3})
            );
            assert!((got - w3).abs() < 2e-6, "{policy}: {got} vs W3 {w3}");
            continue;
        }
        let out = lv.out_file(rec["id"].as_str().unwrap(), &name, "nexus");
        let got = readback_mean_cosine(&inst, &out);
        println!(
            "NATIVE {}",
            json!({"test": "real-quantise-readback", "policy": policy, "mean_cosine_2d": got, "w3_measured": w3})
        );
        assert!((got - w3).abs() < 2e-6, "{policy}: {got} vs W3 {w3}");
        let _ = fs::remove_file(&out);
    }
}

/// Maps a canonical `.nexus` tensor name back to the HF safetensors name.
fn hf_name(n: &str) -> String {
    match n {
        "token_embd.weight" => "model.embed_tokens.weight".to_string(),
        "output_norm.weight" => "model.norm.weight".to_string(),
        _ => {
            let n = n
                .replace(".attn.", ".self_attn.")
                .replace("attn_norm", "input_layernorm")
                .replace("ffn_norm", "post_attention_layernorm");
            format!("model.{n}")
        }
    }
}

/// W3's measurement: mean per-tensor cosine over every 2-D tensor of the
/// compiled `.nexus` against the source checkpoint.
fn readback_mean_cosine(src: &Path, out: &Path) -> f64 {
    let st = nexus_ollama::SafetensorsModel::open(src).unwrap();
    let nx = nexus_ollama::NexusFile::open(out).unwrap();
    let (mut sum, mut n) = (0f64, 0usize);
    for t in &nx.manifest().tensors {
        let hf = hf_name(&t.name);
        let info = st
            .tensor_info(&hf)
            .unwrap_or_else(|| panic!("no source tensor for {hf}"));
        if info.shape.len() != 2 {
            continue;
        }
        let a = st.read_tensor_f32(&hf).unwrap();
        let b = nx.read_tensor_f32(&t.name).unwrap();
        sum += nexus_runtime::native_io::cosine(&a, &b);
        n += 1;
    }
    assert!(n > 100, "expected many 2-D tensors, got {n}");
    sum / n as f64
}

// ---------------------------------------------------------- connector train --

/// `{"x":[..],"t":[..]}` rows: `t = M x + noise` when `related`, else random.
fn write_pairs(path: &Path, rows: usize, related: bool, seed: u64) {
    let mut r = Rng(seed);
    let (di, dt) = (8usize, 6usize);
    let m: Vec<f32> = (0..di * dt).map(|_| r.normal()).collect();
    let mut s = String::new();
    for _ in 0..rows {
        let x: Vec<f32> = (0..di).map(|_| r.normal()).collect();
        let t: Vec<f32> = if related {
            (0..dt)
                .map(|j| (0..di).map(|k| m[j * di + k] * x[k]).sum::<f32>() + 0.01 * r.normal())
                .collect()
        } else {
            (0..dt).map(|_| r.normal() + 0.001).collect()
        };
        s.push_str(&format!("{{\"x\":{x:?},\"t\":{t:?}}}\n"));
    }
    fs::write(path, s).unwrap();
}

impl Live {
    /// Submits to the connector route with a native work order and waits.
    async fn connector(&self, body: Value) -> (u16, Value, Value) {
        let (s, j) = self.post("/v1/nexus/jobs/connector", body).await;
        if s != 202 {
            return (s, j, Value::Null);
        }
        let id = j["job"]["id"].as_str().unwrap().to_string();
        let rec = self.wait(&id).await;
        let (_, res) = self.get(&format!("/v1/nexus/jobs/{id}/result")).await;
        (s, rec, res)
    }
}

fn connector_body(
    kind: &str,
    enc: &Path,
    lm: &Path,
    ds: &Path,
    extra: Value,
    digests: (String, String, String),
) -> Value {
    let mut native = json!({"op": "connector", "connector_kind": kind, "encoder_path": enc,
        "language_model_path": lm, "dataset_path": ds, "hidden": 32, "rank": 8, "alpha": 8.0,
        "epochs": 60, "lr": 0.05, "batch": 16, "seed": 3});
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        native[k] = v;
    }
    json!({"backend": "connector-peft", "encoder_digest": digests.0, "language_model_digest": digests.1,
           "dataset_digest": digests.2, "connector_kind": kind, "recipe_blob_sha256": recipe(),
           "output_name": "conn", "confirmed": true, "native": native})
}

#[tokio::test]
async fn connector_training_is_real_measured_and_gated() {
    let sc = scratch("connector");
    let lv = live(&sc.0.join("models")).await;
    let (enc, lm) = (
        sc.0.join("encoder.safetensors"),
        sc.0.join("lm.safetensors"),
    );
    write_st(&enc, &rand_tensors(1, Dt::F32));
    write_st(&lm, &rand_tensors(2, Dt::F32));
    let (good, bad) = (sc.0.join("good.jsonl"), sc.0.join("bad.jsonl"));
    write_pairs(&good, 400, true, 5);
    write_pairs(&bad, 400, false, 6);
    let dg = |ds: &Path| (sha256_hex(&enc), sha256_hex(&lm), sha256_hex(ds));

    for kind in ["projector", "adapter"] {
        let (s, rec, res) = lv
            .connector(connector_body(kind, &enc, &lm, &good, json!({}), dg(&good)))
            .await;
        assert_eq!(s, 202);
        assert_eq!(rec["state"], "completed", "{kind}: {rec} {res}");
        let r = &res["report"];
        println!(
            "NATIVE {}",
            json!({"test": "connector", "kind": kind, "report": r})
        );
        assert!(r["cosine_after"].as_f64().unwrap() > 0.9, "{r}");
        assert!(r["cosine_after"].as_f64().unwrap() > r["baseline_cosine"].as_f64().unwrap() + 0.5);
        // Bound to both parents by digest, dataset recorded as the training set.
        let rec_json = &res["production_record"];
        assert_eq!(rec_json["job_kind"], format!("connector:{kind}"));
        let parents: Vec<String> = rec_json["parents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["sha256"].as_str().unwrap().to_string())
            .collect();
        assert!(
            parents.contains(&sha256_hex(&enc)) && parents.contains(&sha256_hex(&lm)),
            "{rec_json}"
        );
        // The output is a real safetensors with the expected tensor names.
        let id = rec["id"].as_str().unwrap();
        let out = lv.out_file(id, "conn", "safetensors");
        assert_eq!(sha256_hex(&out), res["output"]["sha256"].as_str().unwrap());
        let names = fs::read(&out).unwrap();
        let text = String::from_utf8_lossy(&names[..names.len().min(2000)]).to_string();
        assert!(text.contains(if kind == "projector" {
            "linear_1.weight"
        } else {
            "lora_A.weight"
        }));
        assert_no_paths(&res, &sc.0);
    }

    // Deterministic.
    let (_, _, a) = lv
        .connector(connector_body(
            "adapter",
            &enc,
            &lm,
            &good,
            json!({}),
            dg(&good),
        ))
        .await;
    let (_, _, b) = lv
        .connector(connector_body(
            "adapter",
            &enc,
            &lm,
            &good,
            json!({}),
            dg(&good),
        ))
        .await;
    assert_eq!(a["output"]["sha256"], b["output"]["sha256"]);

    // Unrelated targets cannot pass the gate; the output is removed.
    let (_, rec, res) = lv
        .connector(connector_body(
            "projector",
            &enc,
            &lm,
            &bad,
            json!({}),
            dg(&bad),
        ))
        .await;
    assert_eq!(rec["state"], "failed", "{rec} {res}");
    assert_eq!(res["gate"]["verdict"], "hold");
    assert!(res.get("production_record").is_none() || res["production_record"].is_null());
    assert!(!lv
        .out_file(rec["id"].as_str().unwrap(), "conn", "safetensors")
        .exists());

    // A caller can only tighten the floor.
    let (_, rec, _) = lv
        .connector(connector_body(
            "adapter",
            &enc,
            &lm,
            &good,
            json!({"min_cosine": 1.0}),
            dg(&good),
        ))
        .await;
    assert_eq!(rec["state"], "failed");
}

#[tokio::test]
async fn connector_inputs_are_checked() {
    let sc = scratch("connector-refuse");
    let lv = live(&sc.0.join("models")).await;
    let (enc, lm, junk) = (
        sc.0.join("e.safetensors"),
        sc.0.join("l.safetensors"),
        sc.0.join("j.safetensors"),
    );
    write_st(&enc, &rand_tensors(1, Dt::F32));
    write_st(&lm, &rand_tensors(2, Dt::F32));
    fs::write(&junk, b"this is not a safetensors file at all").unwrap();
    let ds = sc.0.join("d.jsonl");
    write_pairs(&ds, 200, true, 5);
    let ok = (sha256_hex(&enc), sha256_hex(&lm), sha256_hex(&ds));

    // Kind in the work order must equal the request's kind.
    let mut body = connector_body("adapter", &enc, &lm, &ds, json!({}), ok.clone());
    body["native"]["connector_kind"] = json!("projector");
    let (s, j, _) = lv.connector(body).await;
    assert_eq!(s, 422, "{j}");
    // Not confirmed.
    let mut body = connector_body("adapter", &enc, &lm, &ds, json!({}), ok.clone());
    body["confirmed"] = json!(false);
    assert_eq!(lv.connector(body).await.0, 422);
    // Same digest for encoder and language model.
    let body = connector_body(
        "adapter",
        &enc,
        &enc,
        &ds,
        json!({}),
        (ok.0.clone(), ok.0.clone(), ok.2.clone()),
    );
    assert_eq!(lv.connector(body).await.0, 422);
    // A work order of another op is refused on this route.
    let mut body = connector_body("adapter", &enc, &lm, &ds, json!({}), ok.clone());
    body["native"] = json!({"op": "train", "dataset_path": ds});
    assert_eq!(lv.connector(body).await.0, 422);
    // Out-of-range hyper-parameter.
    let body = connector_body(
        "adapter",
        &enc,
        &lm,
        &ds,
        json!({"epochs": 999999}),
        ok.clone(),
    );
    assert_eq!(lv.connector(body).await.0, 422);
    // A wrong declared digest fails the job.
    let body = connector_body(
        "adapter",
        &enc,
        &lm,
        &ds,
        json!({}),
        ("a".repeat(64), ok.1.clone(), ok.2.clone()),
    );
    let (_, rec, _) = lv.connector(body).await;
    assert_eq!(rec["state"], "failed");
    // An encoder that is not a safetensors file fails the job.
    let body = connector_body(
        "adapter",
        &junk,
        &lm,
        &ds,
        json!({}),
        (sha256_hex(&junk), ok.1.clone(), ok.2.clone()),
    );
    let (_, rec, res) = lv.connector(body).await;
    assert_eq!(rec["state"], "failed", "{rec} {res}");
}

// ------------------------------------------- training-output consent link --

/// `UNX-SEC-18`: a training job on a person's data names its consent; the
/// route refuses an unknown or revoked consent, the trained weights carry the
/// consent in the production record, and revoking the consent stops the job
/// and moves its folder (weights, result) into quarantine, so the result
/// route answers 410 and the weights are no longer where they were.
#[tokio::test]
async fn revoking_a_consent_quarantines_what_was_trained_under_it() {
    let sc = scratch("consentlink");
    let lv = live(&sc.0.join("models")).await;
    let d1 = sc.0.join("voice-features.jsonl");
    write_blobs(&d1, 300, 8, 3, 11, 0);
    let cid = "consent-5555555555555555555555555555aaaa";
    let other = "consent-6666666666666666666666666666bbbb";
    let train = |consents: Vec<&str>| {
        json!({"work": {"op": "train", "dataset_path": d1, "hidden": 8, "epochs": 5, "lr": 0.05, "batch": 16, "seed": 1},
               "consent_record_ids": consents})
    };
    let submit = |job: Value| {
        json!({"job": job, "recipe_blob_sha256": recipe(), "input_digests": [sha256_hex(&d1)],
               "output_name": "voice-mlp", "confirmed": true})
    };

    // 1. An unknown consent is refused before any job exists.
    let (s, j) = lv
        .post("/v1/nexus/jobs/native", submit(train(vec![cid])))
        .await;
    assert_eq!(s, 422, "{j}");
    assert!(
        j["error"].as_str().unwrap().contains("consent-unknown"),
        "{j}"
    );
    let (_, jobs) = lv.get("/v1/nexus/jobs").await;
    let before = jobs["jobs"].as_array().map(|a| a.len()).unwrap_or(0);

    // 2. Record two written consents; train one job under each.
    for (id, subject) in [(cid, "Test Speaker"), (other, "Other Speaker")] {
        let (s, j) = lv
            .post(
                "/v1/nexus/media/consent",
                json!({"id": id, "subject": subject, "purpose": "train a voice feature classifier",
                       "scope": "voice-cloning", "granted_date": "2026-11-29", "written": true}),
            )
            .await;
        assert_eq!((s, j["ok"].clone()), (200, json!(true)), "{j}");
    }
    let mut ids = Vec::new();
    for c in [cid, other] {
        let (s, j) = lv
            .post("/v1/nexus/jobs/native", submit(train(vec![c])))
            .await;
        assert_eq!(s, 202, "{j}");
        let id = j["job"]["id"].as_str().unwrap().to_string();
        let rec = lv.wait(&id).await;
        assert_eq!(rec["state"], "completed", "{rec}");
        let (_, res) = lv.get(&format!("/v1/nexus/jobs/{id}/result")).await;
        assert_eq!(
            res["production_record"]["consent_record_ids"],
            json!([c]),
            "{res}"
        );
        assert!(lv.out_file(&id, "voice-mlp", "safetensors").exists());
        ids.push(id);
    }
    let (_, jobs) = lv.get("/v1/nexus/jobs").await;
    assert_eq!(
        jobs["jobs"].as_array().map(|a| a.len()).unwrap_or(0),
        before + 2,
        "the refused submit made no job"
    );

    // 3. Revoke the first consent: its job is quarantined, the other is not.
    let (s, j) = lv
        .post(
            "/v1/nexus/media/consent/revoke",
            json!({"id": cid, "date": "2026-11-29"}),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(j["ok"], json!(true), "{j}");
    assert_eq!(j["quarantined_training_jobs"], json!(1), "{j}");
    println!(
        "NATIVE {}",
        json!({"test": "consent-link-revoke", "answer": j})
    );
    let r = lv
        .client
        .get(format!("{}/v1/nexus/jobs/{}/result", lv.base, ids[0]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 410);
    assert!(!lv.out_file(&ids[0], "voice-mlp", "safetensors").exists());
    assert!(lv
        .models
        .join("production-jobs/.quarantine")
        .join(&ids[0])
        .join("voice-mlp.safetensors")
        .exists());
    let (s, _) = lv.get(&format!("/v1/nexus/jobs/{}/result", ids[1])).await;
    assert_eq!(s, 200, "the other consent's job is untouched");
    assert!(lv.out_file(&ids[1], "voice-mlp", "safetensors").exists());

    // 4. A revoked consent cannot start a new job.
    let (s, j) = lv
        .post("/v1/nexus/jobs/native", submit(train(vec![cid])))
        .await;
    assert_eq!(s, 422, "{j}");
    assert!(
        j["error"].as_str().unwrap().contains("consent-revoked"),
        "{j}"
    );

    // 5. The answer and the link hold ids only, no local path.
    assert_no_paths(&j, &sc.0);
    let link = fs::read_to_string(
        lv.models
            .join("training-consent-links")
            .join(format!("{}.json", ids[0])),
    )
    .unwrap();
    assert!(!link.contains(sc.0.to_str().unwrap()));
    assert!(
        link.contains("\"quarantined_date\": \"2026-11-29\""),
        "{link}"
    );
}

/// `UNX-SEC-18`: a running job is stopped by the revocation, and nothing it
/// would have trained is left in the live store.
#[tokio::test]
async fn revoking_a_consent_stops_a_running_training_job() {
    let sc = scratch("consentstop");
    let lv = live(&sc.0.join("models")).await;
    let d1 = sc.0.join("big.jsonl");
    write_blobs(&d1, 4000, 32, 4, 12, 0);
    let cid = "consent-7777777777777777777777777777cccc";
    let (s, _) = lv
        .post(
            "/v1/nexus/media/consent",
            json!({"id": cid, "subject": "Test Speaker", "purpose": "train", "scope": "voice-cloning",
                   "granted_date": "2026-11-29", "written": true}),
        )
        .await;
    assert_eq!(s, 200);
    let (s, j) = lv
        .post(
            "/v1/nexus/jobs/native",
            json!({"job": {"work": {"op": "train", "dataset_path": d1, "hidden": 64, "epochs": 400,
                                     "lr": 0.01, "batch": 8, "seed": 2},
                           "consent_record_ids": [cid]},
                   "recipe_blob_sha256": recipe(), "input_digests": [sha256_hex(&d1)],
                   "output_name": "long", "confirmed": true}),
        )
        .await;
    assert_eq!(s, 202, "{j}");
    let id = j["job"]["id"].as_str().unwrap().to_string();
    // Wait until it runs.
    for _ in 0..200 {
        let (_, r) = lv.get(&format!("/v1/nexus/jobs/{id}")).await;
        if r["state"] == "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (_, j) = lv
        .post(
            "/v1/nexus/media/consent/revoke",
            json!({"id": cid, "date": "2026-11-29"}),
        )
        .await;
    assert_eq!(j["quarantined_training_jobs"], json!(1), "{j}");
    let rec = lv.wait(&id).await;
    println!(
        "NATIVE {}",
        json!({"test": "consent-link-stop", "state": rec["state"]})
    );
    assert_eq!(rec["state"], "cancelled", "{rec}");
    assert!(!lv
        .models
        .join("production-jobs")
        .join(&id)
        .join("long.safetensors")
        .exists());
}
