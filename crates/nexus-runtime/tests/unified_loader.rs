// =============================================================================
// File: crates/nexus-runtime/tests/unified_loader.rs
// Purpose: Integration tests for the unified `.nexus` / `.nxm` loader
//          (`UNX-FMT-02`) as the runtime's HTTP routes use it.
// Inputs:  Synthetic models compiled into a scratch models folder, plus
//          deliberately mislabelled and malformed files.
// Outputs: Test pass/fail only.
// Trust boundary: The models folder is treated as untrusted content; requests
//          arrive over a loopback-only test server.
// Security controls exercised:
//   - CWE-436: a `.nxm` file renamed to `.nexus` is refused on inspect and on
//     generation, instead of being parsed as the kind its name claims.
//   - CWE-20: a file with unknown magic is refused with a format error.
//   - Regression: real `.nexus` v1 and `.nxm` v2 files still open and list.
// Dependencies: the crates' own test dependencies (`tokio`, `reqwest`, `axum`).
// =============================================================================

use nexus_ollama::{
    build_synthetic_transformer_gguf, compile_gguf, open_container, CompileOptions, ContainerKind,
    NxmV2Container, OpenedContainer, QuantPolicy, DEFAULT_MAX_NXM_BYTES,
};
use nexus_runtime::{build_router, RuntimeAppState};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Scratch folder under Cargo's per-target temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "nexus_unified_loader_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn nxm_bytes() -> Vec<u8> {
    NxmV2Container {
        seg0_superblock_json: r#"{"family":"unit-nxm","num_layers":1}"#.into(),
        seg1_execution_dag_json: "{}".into(),
        seg2_tiled_weights: vec![9; 16],
        seg3_ssm_state_templates: vec![],
        seg4_spatial_engram_index: vec![],
        seg5_verifier_grammar_contracts: vec![],
        seg6_multimodal_codecs: vec![],
        seg7_cow_episodic_adapter_ring: vec![],
        encrypted_segments_mask: 0,
        global_merkle_root: [3u8; 32],
    }
    .to_page_aligned_bytes()
    .unwrap()
}

/// Builds a models folder with one good file of each kind and two bad files.
fn populate(models: &Path, scratch: &Path) {
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: false,
    };
    let src = scratch.join("src.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(&src, &models.join("tiny.nexus"), &opts).unwrap();
    fs::write(models.join("cells.nxm"), nxm_bytes()).unwrap();
    // `.nxm` content under a `.nexus` name: the interpretation-conflict case.
    fs::write(models.join("disguised.nexus"), nxm_bytes()).unwrap();
    // Unknown magic under a container name.
    fs::write(models.join("junk.nxm"), vec![0x41u8; 8192]).unwrap();
}

#[test]
fn one_entry_point_opens_both_kinds_and_refuses_the_rest() {
    let s = Scratch::new("direct");
    let models = s.path().join("models");
    fs::create_dir_all(&models).unwrap();
    populate(&models, s.path());

    let nexus = open_container(models.join("tiny.nexus"), DEFAULT_MAX_NXM_BYTES).unwrap();
    assert_eq!(nexus.kind(), ContainerKind::NexusV1);
    match nexus {
        OpenedContainer::NexusV1(nf) => assert!(!nf.manifest().tensors.is_empty()),
        other => panic!("expected nexus v1, got {other:?}"),
    }

    let nxm = open_container(models.join("cells.nxm"), DEFAULT_MAX_NXM_BYTES).unwrap();
    assert_eq!(nxm.kind(), ContainerKind::NxmV2);

    assert!(matches!(
        open_container(models.join("disguised.nexus"), DEFAULT_MAX_NXM_BYTES),
        Err(nexus_ollama::Error::Security(_))
    ));
    assert!(matches!(
        open_container(models.join("junk.nxm"), DEFAULT_MAX_NXM_BYTES),
        Err(nexus_ollama::Error::Format(_))
    ));
}

#[tokio::test]
async fn http_routes_use_the_magic_not_the_name() {
    let s = Scratch::new("http");
    let models = s.path().join("models");
    fs::create_dir_all(&models).unwrap();
    populate(&models, s.path());

    let app = build_router(Arc::new(RuntimeAppState::new(&models, Some(512))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client();

    let inspect = |name: &str| {
        let url = format!("{base}/nexus/models/inspect?model={name}");
        let c = client.clone();
        async move { c.get(url).send().await.unwrap() }
    };

    // Good files still inspect as before.
    let r = inspect("tiny.nexus").await;
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.json::<serde_json::Value>().await.unwrap()["format"],
        "nexus-v1"
    );
    let r = inspect("cells.nxm").await;
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.json::<serde_json::Value>().await.unwrap()["format"],
        "nxm-v2"
    );

    // SECURITY: name/content mismatch is a security refusal (CWE-436).
    let r = inspect("disguised.nexus").await;
    assert_eq!(r.status(), 400);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["error"]["type"], "security_error");

    // SECURITY: unknown magic is a format refusal (CWE-20).
    let r = inspect("junk.nxm").await;
    assert_eq!(r.status(), 422);

    // Generation refuses the disguised file before any loading.
    let r = client
        .post(format!("{base}/api/generate"))
        .json(&serde_json::json!({"model": "disguised.nexus", "prompt": "hi", "stream": false}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "status {}", r.status());

    // Listings label files by magic and keep working when a file is bad.
    let tags: serde_json::Value = client
        .get(format!("{base}/api/tags"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let formats: Vec<(String, String)> = tags["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["name"].as_str().unwrap().to_string(),
                m["details"]["format"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        formats.contains(&("cells.nxm".into(), "nxm-v2".into())),
        "{formats:?}"
    );
    assert!(
        formats
            .iter()
            .any(|(n, f)| n.starts_with("tiny") && f == "nexus-v1"),
        "{formats:?}"
    );

    server.abort();
}
