// =============================================================================
// File: crates/nexus-runtime/tests/nns_server.rs
// Scope: Neuro-Synaptic plan task NNS-13 (desktop settings, docs/roadmap/NEURO-SYNAPTIC-PLAN.md).
// Purpose: Checks the two runtime routes the desktop uses to show and change a loaded model's Neuro-Synaptic
//          settings, on a deterministic synthetic MoE model:
//            - `GET /v1/nexus/neuro` lists loaded models with gate `off`, no expert mass and no profile by default
//              (NNS-SR-1);
//            - `POST /v1/nexus/neuro/set` changes the gate and expert mass, and `expert_mass: null` turns it off;
//            - bad values (unknown gate, `calibrate`, out-of-range mass, unknown field, unloaded or path-like model
//              name) are refused and change nothing (NNS-SR-2);
//            - with a management token configured, the POST route needs it (CWE-306) while the GET route does not.
// Trust boundaries: HTTP requests from a local test client to a server bound on 127.0.0.1; synthetic model files in a
//                   per-test temporary folder.
// Security controls exercised: CWE-20 (strict input), CWE-306 (management token), NNS-SR-1, NNS-SR-2.
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures), reqwest and tokio (already dev dependencies).
// =============================================================================

use std::path::PathBuf;
use std::sync::Arc;

use nexus_ollama::{
    build_synthetic_moe_safetensors, compile_safetensors, CompileOptions, QuantPolicy,
};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::Value;

/// Per-test folder under Cargo's target temp dir (never a shared system temp path).
fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nns_server_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Builds `models/moe.nexus` from the synthetic MoE fixture and returns the models folder.
fn models_dir(label: &str) -> PathBuf {
    let dir = tmp(label);
    let (src, models) = (dir.join("src"), dir.join("models"));
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&models).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_safetensors(&src, &models.join("moe.nexus"), &opts).unwrap();
    models
}

/// Starts the router on an ephemeral loopback port with `moe` already loaded; returns the base URL and task.
async fn serve(state: RuntimeAppState) -> (String, tokio::task::JoinHandle<()>) {
    state
        .get_or_load_engine("moe")
        .await
        .expect("synthetic model loads");
    let app = build_router(Arc::new(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base, handle)
}

async fn post(c: &reqwest::Client, base: &str, body: &str, token: Option<&str>) -> (u16, Value) {
    let mut req = c
        .post(format!("{base}/v1/nexus/neuro/set"))
        .header("content-type", "application/json")
        .body(body.to_string());
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let r = req.send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn get(c: &reqwest::Client, base: &str) -> Value {
    let r = c
        .get(format!("{base}/v1/nexus/neuro"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    r.json().await.unwrap()
}

#[tokio::test]
async fn neuro_settings_read_change_and_refuse_bad_values() {
    let models = models_dir("rw");
    let (base, handle) = serve(RuntimeAppState::new(&models, Some(512))).await;
    let c = nexus_tls::http_client();

    // Off by default (NNS-SR-1).
    let body = get(&c, &base).await;
    let m = &body["models"][0];
    assert_eq!(m["model"], "moe");
    assert_eq!(m["gate"], "off");
    assert!(m["expert_mass"].is_null());
    assert_eq!(m["moe"], true);
    assert!(m["profile"].is_null());

    // Change both.
    let (s, b) = post(
        &c,
        &base,
        r#"{"model":"moe","gate":"sffn=0.5","expert_mass":0.8}"#,
        None,
    )
    .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["gate"], "sffn=0.5");
    assert!((b["expert_mass"].as_f64().unwrap() - 0.8).abs() < 1e-6);

    // Bad requests are refused and change nothing (NNS-SR-2).
    for bad in [
        r#"{"model":"moe","gate":"keep=7"}"#,
        r#"{"model":"moe","gate":"calibrate=0.1"}"#,
        // PRC-27 (PC 2026-12-22): `profile` needs an installed `.nxn` profile; this model has none.
        r#"{"model":"moe","gate":"profile"}"#,
        r#"{"model":"moe","gate":"profile","expert_mass":0.6}"#,
        // `tpred` needs predictors trained in this process; accepted, it would be shown as on and do nothing.
        r#"{"model":"moe","gate":"tpred=0.5"}"#,
        r#"{"model":"moe","gate":"tpred=0.5","expert_mass":0.6}"#,
        r#"{"model":"moe","gate":"off","expert_mass":0.2}"#,
        r#"{"model":"moe","gate":"off","expert_mass":1.5}"#,
        r#"{"model":"moe","gate":"off","colour":"red"}"#,
        r#"{"model":"other","gate":"off"}"#,
        r#"{"model":"../moe","gate":"off"}"#,
        r#"{"model":"","gate":"off"}"#,
    ] {
        let (s, _) = post(&c, &base, bad, None).await;
        assert!((400..500).contains(&s), "{bad} gave {s}");
        let m = &get(&c, &base).await["models"][0];
        assert_eq!(m["gate"], "sffn=0.5", "{bad} changed the gate");
        assert!(
            (m["expert_mass"].as_f64().unwrap() - 0.8).abs() < 1e-6,
            "{bad} changed the mass"
        );
    }

    // A field left out keeps its value; `null` turns the expert mass off.
    let (s, b) = post(&c, &base, r#"{"model":"moe","expert_mass":null}"#, None).await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["gate"], "sffn=0.5");
    assert!(b["expert_mass"].is_null());
    let (s, b) = post(&c, &base, r#"{"model":"moe","gate":"off"}"#, None).await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["gate"], "off");
    assert_eq!(
        b["sparse_copies_bytes"], 0,
        "no copy stays with the gate off"
    );
    handle.abort();
}

#[tokio::test]
async fn neuro_set_needs_the_management_token() {
    let models = models_dir("auth");
    let mut state = RuntimeAppState::new(&models, Some(512));
    state.management_token = Some("test-token".to_string());
    let (base, handle) = serve(state).await;
    let c = nexus_tls::http_client();

    // SECURITY: no token and a wrong token are refused before the body is read (CWE-306).
    let body = r#"{"model":"moe","gate":"sffn=0.5"}"#;
    assert_eq!(post(&c, &base, body, None).await.0, 401);
    assert_eq!(post(&c, &base, body, Some("wrong")).await.0, 401);
    assert_eq!(
        get(&c, &base).await["models"][0]["gate"],
        "off",
        "refused calls changed nothing"
    );

    let (s, b) = post(&c, &base, body, Some("test-token")).await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["gate"], "sffn=0.5");
    handle.abort();
}
