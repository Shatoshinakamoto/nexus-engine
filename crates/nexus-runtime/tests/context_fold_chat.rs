// =============================================================================
// File: crates/nexus-runtime/tests/context_fold_chat.rs
// Purpose: CAP-415 and CAP-437 through the running server: with NEXUS_CONTEXT_FOLD_WORDS set, an
//          over-long chat request reaches the model shortened; without it, unchanged.
// Inputs/Outputs: a synthetic model in a scratch dir under CARGO_TARGET_TMPDIR; loopback only.
// Security controls exercised: the switch is off by default; folding is bounded (CWE-400). The
//          switch is process-wide, so the tests take one lock.
// Dependencies: nexus_runtime, nexus_ollama fixtures, reqwest and tokio (existing dev-deps).
// =============================================================================

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};
use nexus_runtime::{build_router, context_live, ChatMessageInput, RuntimeAppState};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};

static SWITCH: Mutex<()> = Mutex::new(());

async fn serve(dir: &Path) -> String {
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
    let app = build_router(Arc::new(RuntimeAppState::new(&models, Some(2048))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// (status, prompt tokens) of one chat request.
async fn ask(base: &str, path: &str, messages: &Value) -> (u16, Option<u64>) {
    let r = nexus_tls::http_client()
        .post(format!("{base}{path}"))
        .json(&json!({"model": "tiny", "stream": false, "max_tokens": 1,
            "options": {"num_predict": 1}, "messages": messages}))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    let n = v["prompt_eval_count"]
        .as_u64()
        .or_else(|| v["usage"]["prompt_tokens"].as_u64());
    (status, n)
}

/// Runs the same request with the switch off and on over both chat routes.
fn off_then_on(tag: &str, messages: Value) {
    let _held = SWITCH.lock().unwrap_or_else(|e| e.into_inner());
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{tag}-{}", std::process::id()));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let base = serve(&dir).await;
        for path in ["/v1/chat/completions", "/api/chat"] {
            std::env::remove_var(context_live::CONTEXT_FOLD_VAR);
            let off = ask(&base, path, &messages).await;
            std::env::set_var(context_live::CONTEXT_FOLD_VAR, "128");
            let on = ask(&base, path, &messages).await;
            std::env::remove_var(context_live::CONTEXT_FOLD_VAR);
            assert_eq!(on.0, 200, "{path}");
            let kept = on.1.expect("prompt count");
            // Off: the model reads everything, or refuses it as too long for its window.
            match off {
                (200, Some(all)) => assert!(kept * 3 < all, "{path}: {kept} of {all}"),
                (status, _) => assert!(status >= 400, "{path}: {status}"),
            }
        }
    });
    let _ = std::fs::remove_dir_all(&dir);
}

fn filler(n: usize) -> String {
    (0..n)
        .map(|i| format!("The shelf {i} holds ordinary stock and nothing to note.\n"))
        .collect()
}

/// CAP-437: a long document with a question at its end is cut to the lines the question is about.
#[test]
fn cap437_long_document_is_answered_from_its_relevant_lines() {
    let text = format!(
        "{}The vault code is amber-42.\n{}\nWhat is the vault code?",
        filler(60),
        filler(60)
    );
    off_then_on("elastic", json!([{"role": "user", "content": text}]));
    let _held = SWITCH.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var(context_live::CONTEXT_FOLD_VAR, "128");
    let mut m = vec![ChatMessageInput {
        role: "user".into(),
        content: text,
    }];
    context_live::apply(&mut m).unwrap();
    std::env::remove_var(context_live::CONTEXT_FOLD_VAR);
    assert!(m[0].content.contains("amber-42"), "{}", m[0].content);
    assert!(m[0].content.ends_with("What is the vault code?"));
}

/// CAP-415: a long history keeps the last turns exact and only the facts of the older ones.
#[test]
fn cap415_long_history_keeps_facts_and_the_last_turns() {
    let mut messages = vec![
        json!({"role": "system", "content": "Be brief."}),
        json!({"role": "user", "content": format!("FACT: the port is 8931.\n{}", filler(40))}),
    ];
    for i in 0..6 {
        let role = if i % 2 == 0 { "assistant" } else { "user" };
        messages.push(json!({"role": role, "content": format!("turn {i}. ok.")}));
    }
    messages.push(json!({"role": "user", "content": "Which port?"}));
    off_then_on("pyramid", Value::Array(messages.clone()));
    let _held = SWITCH.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var(context_live::CONTEXT_FOLD_VAR, "128");
    let mut m: Vec<ChatMessageInput> = messages
        .iter()
        .map(|v| ChatMessageInput {
            role: v["role"].as_str().unwrap().into(),
            content: v["content"].as_str().unwrap().into(),
        })
        .collect();
    context_live::apply(&mut m).unwrap();
    std::env::remove_var(context_live::CONTEXT_FOLD_VAR);
    assert_eq!(m[0].content, "Be brief.");
    assert!(
        m[1].content.contains("FACT: the port is 8931."),
        "{}",
        m[1].content
    );
    assert_eq!(m.len(), 2 + 3);
    assert_eq!(m[4].content, "Which port?");
}
