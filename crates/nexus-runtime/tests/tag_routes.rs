// =============================================================================
// File: crates/nexus-runtime/tests/tag_routes.rs
// Scope: UNX-API-01 (universal .nxm plan): Tag Records on the runtime's routes.
// Purpose: Live HTTP tests for the additive `tag_record` field of
//          /nexus/models/inspect, the `tag_summary` field of /nexus/models/list,
//          and the new /nexus/models/explain and /v1/nexus/taxonomy routes.
// Inputs/Outputs: Builds synthetic `.nexus`, GGUF and safetensors files in a
//          scratch folder, serves them on 127.0.0.1:0 and checks the JSON.
// Trust Boundaries: The `file` query parameter of the explain route is
//          untrusted. These tests send traversal, absolute and link-escape
//          paths (CWE-22, CWE-59) and check that no local path appears in a
//          response (CWE-200, UNX-SR-11).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures), tokio,
//          reqwest, serde_json (all already pinned in the workspace).
// =============================================================================

use nexus_ollama::{
    build_synthetic_transformer_gguf, compile_auto_format, compile_gguf, CompileOptions,
    OutputContainerFormat, QuantPolicy,
};
use nexus_runtime::{build_router, RuntimeAppState};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(label: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("tag_routes_{label}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

/// Writes a minimal, valid safetensors file with a Llama-style tensor table, so the
/// `text.decoder.transformers` fingerprint matches. Data bytes are zeros.
fn write_llama_safetensors(path: &Path) {
    let vocab = 16u64;
    let hidden = 8u64;
    let mut names: Vec<(String, Vec<u64>)> = vec![
        ("model.embed_tokens.weight".into(), vec![vocab, hidden]),
        ("model.norm.weight".into(), vec![hidden]),
        ("lm_head.weight".into(), vec![vocab, hidden]),
    ];
    for l in 0..2 {
        for p in ["q_proj", "k_proj", "v_proj", "o_proj"] {
            names.push((
                format!("model.layers.{l}.self_attn.{p}.weight"),
                vec![hidden, hidden],
            ));
        }
    }
    let mut header = serde_json::Map::new();
    let mut offset = 0u64;
    for (n, shape) in &names {
        let bytes = shape.iter().product::<u64>() * 2;
        header.insert(
            n.clone(),
            serde_json::json!({ "dtype": "F16", "shape": shape, "data_offsets": [offset, offset + bytes] }),
        );
        offset += bytes;
    }
    let mut h = serde_json::to_vec(&serde_json::Value::Object(header)).unwrap();
    while !h.len().is_multiple_of(8) {
        h.push(b' ');
    }
    let mut out = (h.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(&h);
    out.resize(out.len() + offset as usize, 0);
    fs::write(path, out).unwrap();
}

async fn get(client: &reqwest::Client, url: String) -> (u16, serde_json::Value, String) {
    let r = client.get(url).send().await.unwrap();
    let status = r.status().as_u16();
    let text = r.text().await.unwrap();
    let json = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    (status, json, text)
}

#[tokio::test]
async fn tag_routes_are_additive_confined_and_path_free() {
    let s = scratch("live");
    let models = s.0.join("models");
    fs::create_dir_all(&models).unwrap();
    let gguf = models.join("source.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 32,
        verify_digest: false,
    };
    compile_gguf(&gguf, &models.join("tiny.nexus"), &opts).unwrap();
    // MA-19: the same model as an `.nxm` v2 container, as the convert job writes it.
    let q8 = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_auto_format(
        gguf.to_str().unwrap(),
        None,
        &models.join("zz-tiny.nxm"),
        &q8,
        OutputContainerFormat::NxmV2,
    )
    .unwrap();
    write_llama_safetensors(&models.join("llama.safetensors"));
    // A secret outside the models folder, and a link to it inside.
    fs::write(s.0.join("secret.gguf"), b"GGUF-not-really").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(s.0.join("secret.gguf"), models.join("escape.gguf")).unwrap();

    let state = Arc::new(RuntimeAppState::with_persistence(&models, Some(512), None));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let local = s.0.to_string_lossy().to_string();

    // Taxonomy: pinned lists, capability rules and formats.
    let (st, tax, _) = get(&c, format!("{base}/v1/nexus/taxonomy")).await;
    assert_eq!(st, 200);
    assert_eq!(tax["nx_taxonomy_version"], "1.0.0");
    assert!(tax["lists"]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t == "text-generation"));
    assert!(tax["capability_rules"].as_array().unwrap().len() >= 10);
    assert!(tax["formats"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["id"] == "gguf"));

    // List before any record: existing fields unchanged, summary pending.
    let (st, list, _) = get(&c, format!("{base}/nexus/models/list")).await;
    assert_eq!(st, 200);
    let item = &list["models"][0];
    assert_eq!(item["name"], "tiny");
    assert_eq!(item["format"], "nexus-v1");
    assert_eq!(item["tag_summary"]["status"], "pending");

    // Inspect: the old fields plus a validated tag record.
    let (st, ins, text) = get(&c, format!("{base}/nexus/models/inspect?model=tiny")).await;
    assert_eq!(st, 200, "{text}");
    assert_eq!(ins["format"], "nexus-v1");
    assert!(ins["tier_plan"].is_object());
    let rec = &ins["tag_record"];
    assert_eq!(rec["tag_record_version"], 1);
    assert_eq!(rec["format"]["container"], "nexus-v1");
    assert!(rec["subject"]["id"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert!(!text.contains(&local), "no local path in inspect");

    // List after inspect: summary is ready, from the cache.
    let (_, list, _) = get(&c, format!("{base}/nexus/models/list")).await;
    assert_eq!(list["models"][0]["tag_summary"]["status"], "ready");

    // Explain a safetensors decoder: fingerprint and task are derived.
    let (st, ex, text) = get(
        &c,
        format!("{base}/nexus/models/explain?file=llama.safetensors"),
    )
    .await;
    assert_eq!(st, 200, "{text}");
    assert_eq!(ex["sniff"]["format"], "safetensors");
    assert!(ex["fingerprints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["id"] == "text.decoder.transformers"));
    assert!(ex["record"]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["id"] == "text-generation"));
    assert!(ex["capabilities"].is_array());
    assert!(!text.contains(&local), "no local path in explain");

    // Explain a GGUF file.
    let (st, ex, text) = get(&c, format!("{base}/nexus/models/explain?file=source.gguf")).await;
    assert_eq!(st, 200, "{text}");
    assert_eq!(ex["record"]["format"]["container"], "gguf");

    // Mock audit MA-19: our own `.nexus` v1 and `.nxm` v2 containers are read
    // from their verified manifest, so a converted model is a language model
    // with its architecture, size and encoding, not "unknown".
    for (name, enc) in [("tiny.nexus", "ternary-hybrid"), ("zz-tiny.nxm", "q8_0")] {
        let (st, ex, text) = get(&c, format!("{base}/nexus/models/explain?path={name}")).await;
        assert_eq!(st, 200, "{name}: {text}");
        let rec = &ex["record"];
        assert!(
            rec["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == "text-generation"),
            "{name}: {text}"
        );
        assert!(
            rec["roles"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["role"] == "llm"),
            "{name}"
        );
        assert_ne!(rec["architecture"]["arch"], "arch:unknown", "{name}");
        assert!(
            rec["architecture"]["layers"].as_u64().unwrap_or(0) > 0,
            "{name}"
        );
        assert_eq!(rec["format"]["encoding"], enc, "{name}");
        assert!(
            !rec["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|u| u == "tasks" || u == "encoding"),
            "{name}"
        );
        assert!(!text.contains(&local), "no local path in explain of {name}");
    }

    // Mock audit MA-09 / MA-17: the desktop Model Card asks with `?path=` and
    // saves its "You said" note keyed by that same path; the note must come
    // back on the next explain (it used to be stored under "0"*64 and lost).
    let r = c
        .post(format!("{base}/nexus/models/label"))
        .json(&serde_json::json!({ "path": "source.gguf", "notes": "my test note" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().await.unwrap());
    let (st, ex, text) = get(&c, format!("{base}/nexus/models/explain?path=source.gguf")).await;
    assert_eq!(st, 200, "{text}");
    assert_eq!(ex["user_label"]["note"], "my test note");
    // SECURITY: the all-zero placeholder digest and a traversal key are refused (CWE-20, CWE-22).
    for body in [
        serde_json::json!({ "model_sha256": "0".repeat(64), "notes": "x" }),
        serde_json::json!({ "path": "../x.gguf", "notes": "x" }),
    ] {
        let r = c
            .post(format!("{base}/nexus/models/label"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{body}");
    }

    // SECURITY: traversal, absolute, backslash and empty paths are refused (CWE-22).
    for bad in [
        "../secret.gguf",
        "%2Fetc%2Fpasswd",
        "a%5C..%5Cb",
        "",
        "./tiny.nexus",
    ] {
        let (st, body, text) = get(&c, format!("{base}/nexus/models/explain?file={bad}")).await;
        assert_eq!(st, 400, "{bad}: {text}");
        assert_eq!(body["error"]["type"], "security_error");
    }
    // Missing file and a link that leaves the folder look the same (CWE-59, CWE-200).
    let (st, _, text) = get(&c, format!("{base}/nexus/models/explain?file=missing.gguf")).await;
    assert_eq!(st, 404);
    assert!(!text.contains(&local));
    #[cfg(unix)]
    {
        let (st, _, text) = get(&c, format!("{base}/nexus/models/explain?file=escape.gguf")).await;
        assert_eq!(st, 404, "{text}");
        assert!(!text.contains(&local));
    }

    server.abort();
}
