// =============================================================================
// File: crates/nexus-runtime/tests/fit_route_http.rs
// Purpose: live HTTP test of the read-only fit route `GET /v1/nexus/fit` (src/fit_route_http.rs): off by default
//          (404), then on: a listed GGUF gets header facts and a verdict; unknown, traversal and bad-ctx requests
//          are refused; the answer carries no filesystem path.
// Security controls exercised: deny by default (NIST AC-3), contained name resolution (CWE-22), no path disclosure
//          (CWE-200), range checks (CWE-20).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// =============================================================================

use std::sync::Arc;

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::Value;

/// A minimal GGUF v3: arch llama, one block, K and V projections of 2 rows x 4 columns (F32).
fn tiny_gguf() -> Vec<u8> {
    fn s(b: &mut Vec<u8>, t: &str) {
        b.extend((t.len() as u64).to_le_bytes());
        b.extend(t.as_bytes());
    }
    let mut b = b"GGUF".to_vec();
    b.extend(3u32.to_le_bytes());
    b.extend(2u64.to_le_bytes()); // tensors
    b.extend(2u64.to_le_bytes()); // metadata entries
    s(&mut b, "general.architecture");
    b.extend(8u32.to_le_bytes());
    s(&mut b, "llama");
    s(&mut b, "llama.block_count");
    b.extend(4u32.to_le_bytes());
    b.extend(1u32.to_le_bytes());
    for (i, name) in ["blk.0.attn_k.weight", "blk.0.attn_v.weight"]
        .iter()
        .enumerate()
    {
        s(&mut b, name);
        b.extend(2u32.to_le_bytes()); // dims
        b.extend(4u64.to_le_bytes()); // ne0 = columns
        b.extend(2u64.to_le_bytes()); // ne1 = rows
        b.extend(0u32.to_le_bytes()); // F32
        b.extend((i as u64 * 32).to_le_bytes());
    }
    while !b.len().is_multiple_of(32) {
        b.push(0);
    }
    b.extend(vec![0u8; 64]);
    b
}

#[tokio::test]
async fn fit_route_is_off_by_default_then_answers_listed_models_only() {
    let dir = std::env::temp_dir().join(format!("nexus-fitroute-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tiny.gguf"), tiny_gguf()).unwrap();
    let state = Arc::new(RuntimeAppState::new(&dir, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let get = |q: &str| c.get(format!("{base}/v1/nexus/fit?{q}")).send();

    // SECURITY: deny by default.
    assert_eq!(get("model=tiny").await.unwrap().status().as_u16(), 404);
    nexus_runtime::fit_route_http::enable();

    // The listing names the file; find its server model name.
    let listed: Value = c
        .get(format!("{base}/v1/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let name = listed["data"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .filter_map(|m| m["id"].as_str())
                // The listing can include the machine's own models (Ollama / LM Studio stores) on a real PC:
                // take the fixture by its exact name first, never an ambient model that merely contains "tiny".
                .find(|id| *id == "tiny" || *id == "tiny.gguf")
                .or_else(|| {
                    a.iter()
                        .filter_map(|m| m["id"].as_str())
                        .find(|id| id.contains("tiny"))
                })
        })
        .map(str::to_string)
        .unwrap_or_else(|| "tiny".into());

    let r = get(&format!("model={name}&ctx=1024")).await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let text = r.text().await.unwrap();
    assert!(
        !text.contains(dir.to_string_lossy().as_ref()),
        "no paths in the answer"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["basis"], "gguf-header", "{v}");
    assert_eq!(v["facts"]["arch"], "llama");
    assert_eq!(v["facts"]["resident_bytes"], 64);
    // K + V: 2 rows each, f32 KV in the NEXUS layout -> 16 bytes per token.
    assert_eq!(v["facts"]["kv_bytes_per_token"], 16);
    assert_eq!(v["fit"]["kv_bytes_at_ctx"], 16 * 1024);
    assert_eq!(v["fit"]["verdict"], "fits");

    // Refusals.
    assert_eq!(get("model=missing").await.unwrap().status().as_u16(), 404);
    assert_eq!(
        get("model=..%2F..%2Fetc%2Fpasswd")
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        get(&format!("model={name}&ctx=0"))
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        get(&format!("model={name}&ctx=99999999"))
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    let _ = std::fs::remove_dir_all(&dir);
}
