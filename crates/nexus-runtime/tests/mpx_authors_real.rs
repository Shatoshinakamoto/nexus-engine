// =============================================================================
// File: crates/nexus-runtime/tests/mpx_authors_real.rs
// Purpose: Real-model check of MPX-12 (several authors and context feeds) over HTTP. With NEXUS_REAL_AUTHORS_MODEL
//          (a local GGUF path of a chat model, e.g. Qwen 2.5 0.5B Instruct) the runtime is served from a scratch
//          models folder holding a hard link to that file. The owner opens an injectable /api/chat stream, adds an
//          author "Ana" and a context feed "notes"; Ana queues a labelled follow-up question for after the answer,
//          and the feed adds a labelled context chunk. The test checks that both are accepted with their labels,
//          that the follow-up is attached and answered in the same stream, and records the text (`MPX-AUTHORS`
//          lines on stderr). Skips when the variable is unset or the hard link cannot be made.
// Inputs / trust: an operator-supplied local model path; fixed texts; loopback HTTP only.
// Security controls exercised: sub-capabilities limited to labelled turns (CWE-639, CWE-74).
// Dependencies: nexus_runtime, reqwest, tokio, axum (dev-dependencies already used by mpi_inject_http.rs).
// =============================================================================

use nexus_runtime::server::{build_router, RuntimeAppState};
use std::path::PathBuf;
use std::sync::Arc;

fn lines(body: &str) -> Vec<serde_json::Value> {
    body.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authors_and_a_feed_on_a_real_model() {
    let Ok(path) = std::env::var("NEXUS_REAL_AUTHORS_MODEL") else {
        eprintln!("SKIP: NEXUS_REAL_AUTHORS_MODEL not set");
        return;
    };
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("mpx12_real_{}", std::process::id()));
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    // A hard link keeps the file inside the models folder (the server refuses paths that leave it, CWE-22).
    if std::fs::hard_link(&path, models.join("chat.gguf")).is_err() {
        eprintln!("SKIP: cannot hard-link the model into the scratch folder");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let state = Arc::new(RuntimeAppState::new(&models, None));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = nexus_tls::http_client();
    // GGUF files are listed for direct loading under their own names; take the listed one.
    let tags: serde_json::Value = client
        .get(format!("{base}/api/tags"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let model = tags["models"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .filter_map(|m| m["name"].as_str())
                .find(|n| n.contains("chat"))
        })
        .expect("the linked model is listed")
        .to_string();
    eprintln!("MPX-AUTHORS listed as {model}");
    let body = serde_json::json!({
        "model": model, "stream": true, "nexus_inject": true,
        "options": { "num_predict": 200, "temperature": 0.0 },
        "messages": [{ "role": "user", "content": "Write the numbers from one to fifteen as words, one per line." }],
    });
    let mut resp = client
        .post(format!("{base}/api/chat"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "{}",
        resp.text().await.unwrap_or_default()
    );
    let mut text = String::new();
    while !text.contains('\n') {
        text.push_str(&String::from_utf8_lossy(
            &resp.chunk().await.unwrap().expect("stream ended early"),
        ));
    }
    let sid = lines(&text)[0]["nexus_session"]
        .as_str()
        .unwrap()
        .to_string();
    let authors = format!("{base}/v1/nexus/sessions/{sid}/authors");
    let ana: serde_json::Value = client
        .post(&authors)
        .json(&serde_json::json!({ "label": "Ana" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let feed: serde_json::Value = client
        .post(&authors)
        .json(&serde_json::json!({ "label": "notes", "feed": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let aid = ana["author_id"].as_str().expect("author added").to_string();
    let fid = feed["author_id"].as_str().expect("feed added").to_string();
    let r: serde_json::Value = client
        .post(format!("{base}/v1/nexus/authors/{aid}/inject"))
        .json(&serde_json::json!({ "content": "What is the capital of France? Answer in one word.", "when": "after_answer" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    eprintln!("MPX-AUTHORS ana inject {r}");
    assert_eq!(r["author"], "Ana");
    assert!(r["queued_tokens"].as_u64().unwrap() > 0);
    let r: serde_json::Value = client
        .post(format!("{base}/v1/nexus/authors/{fid}/inject"))
        .json(&serde_json::json!({ "content": "The reader only needs the numbers up to ten." }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    eprintln!("MPX-AUTHORS feed inject {r}");
    assert_eq!(r["as"], "context");
    while let Some(chunk) = resp.chunk().await.unwrap() {
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let all = lines(&text);
    let answer: String = all
        .iter()
        .filter_map(|v| v["message"]["content"].as_str())
        .collect();
    let last = all.last().unwrap();
    eprintln!("MPX-AUTHORS model={path}");
    eprintln!("MPX-AUTHORS answer={answer:?}");
    eprintln!(
        "MPX-AUTHORS applied={} follow_ups_applied={} dropped={}",
        last["nexus_injections_applied"],
        last["nexus_follow_ups_applied"],
        last["nexus_follow_ups_dropped"]
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(last["done"], true);
    assert_eq!(
        last["nexus_follow_ups_dropped"], 0,
        "Ana's follow-up was not attached"
    );
    assert!(answer.contains("Paris"), "Ana's question was not answered");
}
