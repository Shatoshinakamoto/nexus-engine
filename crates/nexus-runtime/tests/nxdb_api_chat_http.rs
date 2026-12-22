// =============================================================================
// File: crates/nexus-runtime/tests/nxdb_api_chat_http.rs
// Purpose: PC check NXDB-PC-20 finding 2 (2026-12-21): the desktop chat goes through the proxy's Ollama-style
//          `/api/chat`, which had no NXDB store context (only `/v1/chat/completions` had the hook). This proves over
//          real HTTP on loopback that `/api/chat` now takes `nexus_nxdb` (and `auto_bound`) like `/v1/chat/completions`:
//          the store's context reaches the prompt (more prompt tokens), the response (non-streamed) and the final
//          streamed frame carry `nexus_nxdb` with the store's sources, an unknown store is refused, and the
//          relevance floor (`min_overlap`, default 0.5) leaves an off-topic question without store context.
// Inputs/Outputs: a synthetic model and a two-topic NXDB store in a scratch folder (removed on drop), a server on
//          127.0.0.1 with an OS-assigned port. Needs the real helper: `NXDB_BIN` = absolute path of an `nxdb`
//          binary (nexus-database `cargo build -p nxdb`); skipped without it.
// Security controls exercised: deny by default (feature off refuses an explicit store, CWE-306 / NIST AC-3),
//          unknown store refused, never ignored (CWE-754); context added as data in its own system message.
// Dependencies: nexus_runtime, nexus_nxdb (store builder), nexus_ollama fixtures, reqwest + tokio (dev-deps).
// =============================================================================

use nexus_ollama::build_synthetic_transformer_gguf;
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn helper() -> Option<PathBuf> {
    std::env::var_os("NXDB_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_file())
}

async fn serve(models: &Path) -> String {
    let state = Arc::new(RuntimeAppState::new(models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn post(base: &str, path: &str, body: Value) -> (u16, String) {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    (st, r.text().await.unwrap_or_default())
}

fn json_of(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_chat_gets_nxdb_store_context() {
    let Some(bin) = helper() else {
        eprintln!("skipped: NXDB_BIN not set");
        return;
    };
    std::env::set_var("NEXUS_NXDB_BIN", &bin);
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("nxdb_api_chat_{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&s.0);
    let models = s.0.join("models");
    std::fs::create_dir_all(&models).unwrap();
    build_synthetic_transformer_gguf(&s.0.join("src.gguf")).unwrap();
    nexus_ollama::compile_gguf(
        &s.0.join("src.gguf"),
        &models.join("tiny.nexus"),
        &nexus_ollama::CompileOptions {
            policy: nexus_ollama::QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    // A two-topic store (a store needs at least two topics to route).
    let mut corpus = String::new();
    for (i, (l3, t)) in [
        (
            "space",
            "The rocket launch put three satellites into low earth orbit.",
        ),
        (
            "space",
            "Orbit insertion burns need precise timing and enough fuel in the rocket stage.",
        ),
        (
            "bikes",
            "A motorcycle helmet must be rated for highway speed; gloves protect the hands.",
        ),
        (
            "bikes",
            "Chain tension on a motorcycle is checked with the rear wheel off the ground.",
        ),
    ]
    .iter()
    .enumerate()
    {
        let shard = format!("Notes/all/{l3}/s000");
        corpus.push_str(
            &json!({"id": i, "l1": "Notes", "l2": "all", "l3": l3, "shard": shard, "text": t})
                .to_string(),
        );
        corpus.push('\n');
    }
    std::fs::write(s.0.join("c.jsonl"), corpus).unwrap();
    let store = s.0.join("store");
    nexus_nxdb::store::build(&s.0.join("c.jsonl"), &store, 2).unwrap();
    let base = serve(&models).await;

    let chat = |q: &str, extra: Value| {
        let mut b = json!({"model": "tiny", "messages": [{"role": "user", "content": q}], "stream": false,
            "options": {"num_predict": 1, "temperature": 0.0}});
        if let (Some(o), Some(e)) = (b.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        b
    };
    let q = "When does the rocket need orbit insertion timing?";
    // Off by default: an explicit store is refused, not ignored.
    let (st, _) = post(&base, "/api/chat", chat(q, json!({"nexus_nxdb": "notes"}))).await;
    assert_eq!(
        st, 400,
        "an explicit store is refused while the feature is off"
    );

    let (st, body) = post(
        &base,
        "/v1/nexus/nxdb/config",
        json!({"enabled": true, "auto_bound": false,
               "stores": [{"name": "notes", "path": store.to_string_lossy(), "model": "tiny"}]}),
    )
    .await;
    assert_eq!(st, 200, "{body}");

    let (st, plain) = post(&base, "/api/chat", chat(q, json!({}))).await;
    assert_eq!(st, 200, "{plain}");
    let plain = json_of(&plain);
    assert!(plain.get("nexus_nxdb").is_none());
    let (st, routed) = post(&base, "/api/chat", chat(q, json!({"nexus_nxdb": "notes"}))).await;
    assert_eq!(st, 200, "{routed}");
    let routed = json_of(&routed);
    let (p0, p1) = (
        plain["prompt_eval_count"].as_u64().unwrap(),
        routed["prompt_eval_count"].as_u64().unwrap(),
    );
    assert!(
        p1 > p0 + 10,
        "store context reached the prompt ({p0} -> {p1})"
    );
    assert_eq!(routed["nexus_nxdb"]["store"], "notes", "{routed}");
    assert!(
        routed["nexus_nxdb"]["sources"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "{routed}"
    );
    // Unknown store: refused.
    let (st, _) = post(
        &base,
        "/api/chat",
        chat(q, json!({"nexus_nxdb": "missing"})),
    )
    .await;
    assert_eq!(st, 400);
    // Streamed: the final frame carries the report.
    let (st, text) = post(
        &base,
        "/api/chat",
        chat(q, json!({"nexus_nxdb": "notes", "stream": true})),
    )
    .await;
    assert_eq!(st, 200, "{text}");
    // clippy::double_ended_iterator_last (inherited main drift): NextBack avoids walking the
    // whole iterator; behaviour identical on this finite split.
    let last = text
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .map(json_of)
        .unwrap();
    assert_eq!(last["done"], true, "{last}");
    assert_eq!(last["nexus_nxdb"]["store"], "notes", "{last}");
    // auto_bound: the store bound to `tiny` is used without the field.
    let (st, _) = post(&base, "/v1/nexus/nxdb/config", json!({"auto_bound": true})).await;
    assert_eq!(st, 200);
    let (_, auto) = post(&base, "/api/chat", chat(q, json!({}))).await;
    let auto = json_of(&auto);
    assert_eq!(auto["nexus_nxdb"]["store"], "notes", "{auto}");
    // One request can do without automatic stores; a remote caller of the P2P-AI profile always does.
    let without = json!({"nexus_auto_context": false});
    let (_, bare) = post(&base, "/api/chat", chat(q, without)).await;
    let bare = json_of(&bare);
    assert!(bare.get("nexus_nxdb").is_none(), "{bare}");
    assert_eq!(bare["prompt_eval_count"].as_u64(), Some(p0), "{bare}");
    // Relevance floor (default 0.5): an off-topic question gets no store passages.
    let (st, off) = post(
        &base,
        "/api/chat",
        chat("What is the capital of France?", json!({})),
    )
    .await;
    assert_eq!(st, 200, "{off}");
    let off = json_of(&off);
    assert!(
        off.get("nexus_nxdb").is_none()
            || off["nexus_nxdb"]["sources"]
                .as_array()
                .is_some_and(|a| a.is_empty()),
        "{off}"
    );
    // NXDB-PC-26: the bound store's folder moved away: chats of the model still answer, and the report says the
    // store was skipped; the same store asked for by name is refused.
    let moved = s.0.join("store-moved");
    std::fs::rename(&store, &moved).unwrap();
    let (st, gone) = post(&base, "/api/chat", chat(q, json!({}))).await;
    assert_eq!(st, 200, "{gone}");
    let gone = json_of(&gone);
    assert_eq!(gone["nexus_nxdb"]["skipped"], "store_missing", "{gone}");
    let (st, _) = post(&base, "/api/chat", chat(q, json!({"nexus_nxdb": "notes"}))).await;
    assert_eq!(st, 400);
}
