// =============================================================================
// File: crates/nexus-proxy/tests/pack_auto_budget.rs
// Purpose: CAP-425 through the running proxy: with NEXUS_PACK_AUTO_BUDGET=1 the history sent to
//          the model shrinks for a short question and grows for work over several files; without
//          it the fixed size is used.
// Inputs/Outputs: loopback only; a stand-in upstream records what the proxy forwards.
// Security controls exercised: the switch is off by default and the size is clamped (CWE-400).
//          The switch is process-wide, so this file holds exactly one test.
// Dependencies: the proxy's existing dev-dependencies.
// =============================================================================

use axum::{routing::post, Json, Router};
use nexus_airlock::Airlock;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::NexusStore;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

static SEEN: Mutex<Option<Value>> = Mutex::new(None);

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

/// Words of the request the upstream received for this question.
async fn forwarded_words(base: &str, question: &str) -> usize {
    let mut messages: Vec<Value> = (0..40)
        .map(|i| {
            let role = if i % 2 == 0 { "user" } else { "assistant" };
            json!({"role": role, "content": format!("turn {i} {}", "ordinary filler words here ".repeat(10))})
        })
        .collect();
    messages.push(json!({"role": "user", "content": question}));
    *SEEN.lock().unwrap() = None;
    let r = nexus_tls::http_client()
        .post(format!("{base}/api/chat"))
        .json(&json!({"model": "m", "stream": false, "messages": messages}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let sent = SEEN
        .lock()
        .unwrap()
        .take()
        .expect("the upstream was called");
    sent["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            m["content"]
                .as_str()
                .unwrap_or("")
                .split_whitespace()
                .count()
        })
        .sum()
}

/// CAP-425: the packing size follows the question when the switch is on.
#[test]
fn cap425_packing_size_follows_the_question() {
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let answer = post(|Json(v): Json<Value>| async move {
            *SEEN.lock().unwrap() = Some(v);
            Json(json!({"model": "m", "message": {"role": "assistant", "content": "ok"}, "done": true}))
        });
        let upstream = serve(Router::new().route("/api/chat", answer)).await;
        let base = serve(build_router(AppState {
            config: ProxyConfig {
                ollama_url: upstream,
                ..ProxyConfig::default()
            },
            store: Arc::new(NexusStore::open_in_memory().unwrap()),
            airlock: Arc::new(Airlock::with_threshold(250)),
            cache: Arc::new(ToolCache::new()),
            failure_memory: Arc::new(FailureMemory::new()),
            verifier: Arc::new(Verifier::new()),
            http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
            mcp_gateway: None,
            vision_cache: Default::default(),
            runtime_tuning: Default::default(),
            offline_policy: Default::default(),
        }))
        .await;
        let short = "What is two plus two?";
        let work = "Refactor the codebase across src/a.rs, src/b.rs, src/c.rs and src/d.rs, \
                    migrate every file end to end and rename the architecture types.";
        std::env::remove_var("NEXUS_PACK_AUTO_BUDGET");
        let (short_off, work_off) = (
            forwarded_words(&base, short).await,
            forwarded_words(&base, work).await,
        );
        std::env::set_var("NEXUS_PACK_AUTO_BUDGET", "1");
        let (short_on, work_on) = (
            forwarded_words(&base, short).await,
            forwarded_words(&base, work).await,
        );
        assert!(short_on + 200 < short_off, "{short_on} {short_off}");
        assert!(work_on > work_off + 400, "{work_on} {work_off}");
    });
}
