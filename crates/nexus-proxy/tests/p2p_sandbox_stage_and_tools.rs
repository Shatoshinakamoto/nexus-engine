// =============================================================================
// File: crates/nexus-proxy/tests/p2p_sandbox_stage_and_tools.rs
// Purpose: End-to-end conformance and integration tests for P2P-AI universal
//          sandbox integration tasks `NX-P3` (OS-prefixed dotted tool names),
//          `NX-P4` (per-stage ToolCards & <= 1.2x token ratio), and `NX-P6`
//          (copy-aware system lines & 256-byte tool description prefix).
// Inputs/Outputs: Spawns live Axum proxy + mock upstream Ollama listener on
//                 ephemeral loopback ports; verifies forwarded payloads,
//                 statelessness, and byte-identical tool names.
// Trust Boundaries: Untrusted `tools`, `p2p.stage`, and `messages` payloads.
// Security Controls:
//   - CWE-706: Verifies `universal.`, `linux.`, `windows.`, `macos.`, `gateway.`
//     and unknown prefixes round-trip byte-identical without rewriting.
//   - CWE-639: Verifies request `tools` stay strictly in memory and never write
//     to SQLite `tool_cards`.
//   - CWE-20 / CWE-400: Verifies malformed `p2p.stage` payloads fail closed (`400`)
//     and stage filtering keeps 4-copy packed tokens <= 1.2x of 1-copy tokens.
// Dependencies: `nexus_proxy`, `nexus_p2p_profile`, `tokio`, `axum`, `reqwest`.
// =============================================================================

use axum::{routing::post, Json, Router};
use nexus_p2p_profile::{nexus_id_to_p2p_tool, p2p_tool_to_nexus_id};
use nexus_proxy::{build_router, AppState, ProxyConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn build_copy_tools(copies: &[&str]) -> Vec<Value> {
    let mut out = Vec::new();
    for copy in copies {
        for (tool, extra_desc) in [
            (
                "filesystem.read_file",
                "Read UTF-8 text from workspace path",
            ),
            (
                "filesystem.write_file",
                "Write UTF-8 text atomically to workspace path",
            ),
            (
                "filesystem.list_dir",
                "List directory entries inside workspace copy",
            ),
            (
                "build.run",
                "Execute deterministic build target inside sandbox",
            ),
            (
                "lint.check",
                "Run static linter checks without network access",
            ),
            (
                "git.diff",
                "Inspect uncommitted local git diff without remotes",
            ),
        ] {
            let prefix_header = format!(
                "{copy}: Workspace copy ({copy}) — {extra_desc} — {}",
                "D".repeat(260)
            );
            out.push(json!({
                "type": "function",
                "function": {
                    "name": format!("{copy}.{tool}"),
                    "description": prefix_header,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Relative workspace path" },
                            "target": { "type": "string", "description": "Optional target name" }
                        },
                        "required": ["path"]
                    }
                }
            }));
        }
    }
    out
}

#[tokio::test]
async fn nx_p3_p4_p6_live_proxy_and_upstream_conformance() {
    let tmp_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nexus_nx_p3_p4_p6_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Spawn fake upstream Ollama server recording forwarded JSON bodies.
    let seen_upstream: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_upstream);
    let upstream_app = Router::new().route(
        "/api/chat",
        post(move |Json(body): Json<Value>| {
            let seen = Arc::clone(&seen_clone);
            async move {
                let first_tool_name = body
                    .get("tools")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(|t| t.pointer("/function/name"))
                    .and_then(Value::as_str)
                    .unwrap_or("none")
                    .to_string();
                seen.lock().unwrap().push(body);
                Json(json!({
                    "model": "qwen2.5-coder:7b",
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [{
                            "function": {
                                "name": first_tool_name,
                                "arguments": { "path": "src/lib.rs" }
                            }
                        }]
                    },
                    "done": true
                }))
            }
        }),
    );
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    let cfg = ProxyConfig {
        host: "127.0.0.1".into(),
        port: 0,
        ollama_url: format!("http://{upstream_addr}"),
        db_path: tmp_dir.join("proxy.db").to_string_lossy().to_string(),
        token_budget: 256, // tight budget to force Working Memory pruning!
        airlock_threshold: 250,
        top_k_tools: 5,
        mock_ollama: false,
        runtime_url: None,
    };
    let state = AppState::new(cfg).unwrap();
    let app = build_router(state.clone());
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, app).await;
    });

    let base = format!("http://{proxy_addr}");
    let client = nexus_tls::http_client();

    // 1. NX-P4: Compare 1-copy (`universal` = 6 tools) vs 4-copy (`universal`, `linux`, `windows`, `macos` = 24 tools) WITH `p2p.stage`.
    let one_copy_tools = build_copy_tools(&["universal"]);
    let four_copy_tools = build_copy_tools(&["universal", "linux", "windows", "macos"]);

    let copy_system_line =
        "Workspace copies:\nlinux: Debian 12, /work\nwindows: Windows 11, C:\\work\nuniversal: Ubuntu 24.04 sandbox, /workspace";

    // Build 25 verbose user/assistant turns (> 500 words) so Working Memory pruning fires!
    let mut messages = vec![json!({
        "role": "system",
        "content": copy_system_line
    })];
    for idx in 0..24 {
        messages.push(json!({
            "role": if idx % 2 == 0 { "user" } else { "assistant" },
            "content": format!(
                "Turn {idx} narrative filler discussing cross-platform compilation steps and workspace state with extra words to exceed budget easily."
            )
        }));
    }
    messages.push(json!({
        "role": "user",
        "content": "Read src/lib.rs in universal copy using filesystem.read_file"
    }));

    let preview_1copy: Value = client
        .post(format!("{base}/nexus/packer/preview"))
        .json(&json!({
            "session_id": "s-1copy",
            "messages": messages,
            "tools": one_copy_tools
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let preview_4copy_staged: Value = client
        .post(format!("{base}/nexus/packer/preview"))
        .json(&json!({
            "session_id": "s-4copy",
            "messages": messages,
            "tools": four_copy_tools,
            "p2p": {
                "stage": {
                    "id": "edit",
                    "copies": ["universal"]
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let tokens_1copy = preview_1copy["packed_tokens"].as_u64().unwrap();
    let tokens_4copy_staged = preview_4copy_staged["packed_tokens"].as_u64().unwrap();
    assert!(
        (tokens_4copy_staged as f64) <= (tokens_1copy as f64) * 1.2,
        "NX-P4 violated: 4-copy staged tokens ({tokens_4copy_staged}) > 1.2 * 1-copy tokens ({tokens_1copy})"
    );

    // Verify NX-P6: first 256 bytes of tool descriptions survive verbatim in `[AVAILABLE_TOOL_ENGRAMS]`.
    let engrams = preview_4copy_staged["sections"]["available_tool_engrams"]
        .as_str()
        .unwrap();
    let expected_desc_256 = &one_copy_tools[0]["function"]["description"]
        .as_str()
        .unwrap()[..256];
    assert!(
        engrams.contains(expected_desc_256),
        "NX-P6 violated: first 256 bytes of tool description missing from engrams"
    );
    assert!(
        !engrams.contains("windows.filesystem"),
        "NX-P4 violated: non-stage windows tool leaked into edit stage engrams"
    );

    // 2. Live `/api/chat` round-trip: verify `p2p` stripped, copy-aware system line preserved (`NX-P6`),
    //    only `universal.*` tools forwarded (`NX-P4`), `universal.filesystem.read_file` returned byte-identical (`NX-P3`),
    //    and zero caller tools written to SQLite (`CWE-639`).
    let chat_resp = client
        .post(format!("{base}/api/chat"))
        .json(&json!({
            "model": "qwen2.5-coder:7b",
            "messages": messages,
            "tools": four_copy_tools,
            "p2p": {
                "stage": {
                    "id": "edit",
                    "copies": ["universal"]
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_resp.status(), 200);
    let chat_json: Value = chat_resp.json().await.unwrap();
    assert_eq!(
        chat_json["message"]["tool_calls"][0]["function"]["name"],
        "universal.filesystem.read_file"
    );

    {
        let recorded = seen_upstream.lock().unwrap();
        let forwarded = recorded.last().expect("upstream received request");
        assert!(forwarded.get("p2p").is_none(), "p2p field must be stripped");
        let fwd_tools = forwarded["tools"].as_array().unwrap();
        assert_eq!(fwd_tools.len(), 6);
        let sys_msg = forwarded["messages"][0]["content"].as_str().unwrap();
        assert!(
            sys_msg.contains("linux: Debian 12, /work")
                && sys_msg.contains("windows: Windows 11, C:\\work"),
            "NX-P6 violated: copy-aware system lines dropped or rewritten under WM pressure: {sys_msg}"
        );
    }

    assert_eq!(
        state.store.list_tool_cards().unwrap().len(),
        0,
        "CWE-639 violated: caller request tools must never persist into SQLite"
    );

    // 3. Unknown prefixes pass through byte-identical without stage hint (`NX-P3`), and malformed `p2p.stage` -> 400.
    let unknown_tools = vec![json!({
        "type": "function",
        "function": {
            "name": "customvendor.pkg.deploy_artifact",
            "description": "Custom vendor tool",
            "parameters": { "type": "object", "properties": {} }
        }
    })];
    for name in [
        "universal.filesystem.read_file",
        "linux.build.run",
        "windows.filesystem.write_file",
        "macos.xcode.test",
        "gateway.drafts.sync",
        "customvendor.pkg.deploy_artifact",
    ] {
        let mapped = p2p_tool_to_nexus_id(name);
        assert_eq!(nexus_id_to_p2p_tool(&mapped), name);
    }
    let custom_resp: Value = client
        .post(format!("{base}/api/chat"))
        .json(&json!({
            "model": "qwen2.5-coder:7b",
            "messages": [{"role": "user", "content": "deploy"}],
            "tools": unknown_tools
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        custom_resp["message"]["tool_calls"][0]["function"]["name"],
        "customvendor.pkg.deploy_artifact"
    );

    let bad_stage = client
        .post(format!("{base}/api/chat"))
        .json(&json!({
            "model": "qwen2.5-coder:7b",
            "messages": [{"role": "user", "content": "hi"}],
            "p2p": { "stage": { "id": "", "copies": [] } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_stage.status(), 400);

    proxy_handle.abort();
    upstream_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
