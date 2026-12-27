// =============================================================================
// File: crates/nexus-runtime/tests/shadow_test_route.rs
// Purpose: CAP-432 through the running server: an overlay is made from a changed model, and one
//          prompt is answered with two overlays side by side. Each answer is compared with what the
//          server's own chat says for the corresponding whole model.
// Inputs/Outputs: synthetic models in a scratch folder under CARGO_TARGET_TMPDIR; loopback only.
// Security controls exercised: overlays of another model and unsafe names are refused (CWE-22,
//          CWE-345); the model file is not written.
// Dependencies: nexus_runtime, nexus_ollama fixtures, reqwest and tokio (existing dev-deps).
// =============================================================================

use nexus_ollama::nexus_format::NexusFile;
use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

fn models(dir: &Path) -> std::path::PathBuf {
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    let src = dir.join("dense.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&src, &models.join("tiny.nexus"), &opts).unwrap();
    // A second model of the same shape: one tensor's bytes changed.
    let (at, len) = {
        let f = NexusFile::open(models.join("tiny.nexus")).unwrap();
        let t = f
            .manifest()
            .tensors
            .iter()
            .filter(|t| t.shape.len() == 2)
            .max_by_key(|t| (t.shape[0], t.byte_len))
            .unwrap()
            .clone();
        (f.header().payload_offset as u64 + t.byte_offset, t.byte_len)
    };
    let mut bytes = std::fs::read(models.join("tiny.nexus")).unwrap();
    for b in &mut bytes[at as usize..(at + len / 2) as usize] {
        *b ^= 0x55;
    }
    std::fs::write(models.join("changed.nexus"), bytes).unwrap();
    models
}

async fn post(base: &str, path: &str, body: Value) -> (u16, Value) {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

#[test]
fn cap432_two_overlays_answer_side_by_side() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("shadow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let models = models(&dir);
    let original = std::fs::read(models.join("tiny.nexus")).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        // The changed copy no longer matches its recorded digest, so the server is told not to check it.
        std::env::set_var("NEXUS_VERIFY_WEIGHTS", "0");
        let app = build_router(Arc::new(RuntimeAppState::new(&models, Some(2048))));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let delta = |name: &str| json!({"model": "tiny", "candidate": "changed", "name": name});
        let (status, v) = post(&base, "/v1/nexus/shadow/delta", delta("d1")).await;
        assert_eq!((status, &v["changed_tensors"]), (200, &json!(1)), "{v}");
        let (status, v) = post(&base, "/v1/nexus/shadow/delta", delta("d1")).await;
        assert_eq!(status, 400, "never overwritten: {v}");
        // An overlay that writes nothing different: the other branch is the model as it is.
        let f = NexusFile::open(models.join("tiny.nexus")).unwrap();
        let first = f.manifest().tensors[0].clone();
        let bytes = f.tensor_file_bytes(&first).unwrap()[..4].to_vec();
        let sha = nexus_runtime::fourth_mode_core::file_sha256(&models.join("tiny.nexus")).unwrap();
        let mut same = nexus_runtime::fourth_mode_core::NxDeltaOverlay::new(sha);
        same.append(&first.name, 0, &bytes).unwrap();
        std::fs::write(models.join("same.nxdelta"), same.to_sidecar_bytes().unwrap()).unwrap();

        let run = |a: &str, b: &str| {
            json!({"model": "tiny", "delta_a": a, "delta_b": b, "prompt": "hi", "max_tokens": 8})
        };
        let (status, v) = post(&base, "/v1/nexus/shadow/test", run("same", "d1")).await;
        assert_eq!(status, 200, "{v}");
        for (model, key) in [("tiny", "output_a"), ("changed", "output_b")] {
            let chat = json!({"model": model, "stream": false,
                "options": {"temperature": 0, "num_predict": 8},
                "messages": [{"role": "user", "content": "hi"}]});
            let (status, c) = post(&base, "/api/chat", chat).await;
            assert_eq!(status, 200, "{c}");
            assert_eq!(v[key], c["message"]["content"], "{key}: {v} {c}");
        }
        assert_eq!(v["differs"], true, "{v}");
        for (a, b) in [("same", "../d1"), ("same", "missing")] {
            let (status, v) = post(&base, "/v1/nexus/shadow/test", run(a, b)).await;
            assert_eq!(status, 400, "{v}");
        }
        // An overlay of another file is refused.
        let mut other = run("d1", "d1");
        other["model"] = json!("changed");
        let (status, v) = post(&base, "/v1/nexus/shadow/test", other).await;
        assert!(status >= 400, "{v}");
    });
    assert_eq!(std::fs::read(models.join("tiny.nexus")).unwrap(), original);
    let _ = std::fs::remove_dir_all(&dir);
}
