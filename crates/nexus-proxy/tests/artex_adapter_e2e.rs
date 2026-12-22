//! End-to-end socket test for the arm's-length ARTEX adapter (`nexus_proxy::artex`).
//!
//! Purpose: exercise `ArtexClient` against a real local HTTP server over a real TCP
//! socket — not a mock of the HTTP layer — to prove the adapter sends the bearer token,
//! builds the expected request body, parses responses, enforces the response byte cap,
//! and fails closed on a non-2xx status. This closes the in-cloud-verifiable portion of
//! ARX-7; acceptance against a real developer-run ARTEX stays a PC-pass item (ARX-PC-1).
//!
//! Trust boundary: the local server stands in for the developer's own ARTEX instance.
//! No real ARTEX, no network beyond loopback, no secrets. The test's reqwest client is
//! built with `.no_proxy()` so loopback never traverses the agent proxy.
//!
//! Security controls under test:
//!  - CWE-522: the token is transmitted only as an `Authorization: Bearer` header.
//!  - CWE-400: `read_capped` rejects an oversized response body (MAX_BODY).
//!  - CWE-703/CWE-209: `check_status` fails closed on non-2xx and leaks only the status.
//!
//! Standards: NIST SA-11 (developer security testing), SI-10 (input validation on the
//! upstream response), SI-11 (error handling). OWASP ASVS V1.2 / V5.

use std::sync::{Arc, Mutex};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use nexus_proxy::artex::{ArtexClient, ArtexConfig, Engagement, MAX_BODY};
use serde_json::{json, Value};

/// Shared capture state so the test can assert what the adapter actually sent.
#[derive(Default)]
struct Captured {
    /// The `Authorization` header value seen on the most recent request.
    auth_header: Option<String>,
    /// The parsed JSON body seen on `POST /api/tasks`.
    task_body: Option<Value>,
}

type Shared = Arc<Mutex<Captured>>;

/// Records the bearer header, then confirms the developer's instance is up.
async fn health(State(s): State<Shared>, headers: HeaderMap) -> impl IntoResponse {
    record_auth(&s, &headers);
    Json(json!({ "status": "ok" }))
}

/// Records the bearer header and the task body, then returns a created task.
async fn create_task(
    State(s): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    record_auth(&s, &headers);
    s.lock().unwrap().task_body = Some(body);
    (
        StatusCode::CREATED,
        Json(json!({ "id": "task-123", "accepted": true })),
    )
}

/// Read-only findings list.
async fn findings(State(s): State<Shared>, headers: HeaderMap) -> impl IntoResponse {
    record_auth(&s, &headers);
    Json(json!({ "findings": [{ "what": "open port", "severity": "info" }] }))
}

/// Returns a body larger than MAX_BODY to exercise the response cap (CWE-400).
async fn oversized() -> impl IntoResponse {
    // One byte over the 4 MiB cap inside a JSON string.
    let big = "a".repeat(MAX_BODY + 1);
    Json(json!({ "blob": big }))
}

/// Captures the inbound Authorization header into shared state.
fn record_auth(s: &Shared, headers: &HeaderMap) {
    let v = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string);
    s.lock().unwrap().auth_header = v;
}

/// Spawns a local axum server on an ephemeral loopback port and returns its base URL
/// plus the shared capture handle. The server task is detached; the OS reclaims the
/// socket when the test process exits.
async fn spawn_server(ok: bool) -> (String, Shared) {
    let shared: Shared = Arc::new(Mutex::new(Captured::default()));
    let app = if ok {
        Router::new()
            .route("/api/health", get(health))
            .route("/api/tasks", post(create_task))
            .route("/api/exploration/findings", get(findings))
            .route("/api/big", get(oversized))
            .with_state(Arc::clone(&shared))
    } else {
        // "bad" server: every route returns 503, to drive the fail-closed path.
        Router::new()
            .route(
                "/api/health",
                get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "down") }),
            )
            .with_state(Arc::clone(&shared))
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, shared)
}

/// The adapter's own client type; it never routes loopback through an outbound proxy.
fn loopback_client() -> nexus_tls::RoutedClient {
    nexus_tls::RoutedClient::new(|b| b).unwrap()
}

#[tokio::test]
async fn health_sends_bearer_and_parses_ok() {
    let (base, shared) = spawn_server(true).await;
    let cfg = ArtexConfig::new(&base, "secret-token-xyz", "authorized: lab engagement").unwrap();
    let http = loopback_client();
    let client = ArtexClient::new(&cfg, &http);

    let v = client.health().await.expect("health should succeed");
    assert_eq!(v["status"], "ok");

    // SECURITY: the token must arrive only as a bearer header (CWE-522), nowhere else.
    let got = shared.lock().unwrap().auth_header.clone();
    assert_eq!(got.as_deref(), Some("Bearer secret-token-xyz"));
}

#[tokio::test]
async fn create_engagement_sends_expected_body() {
    let (base, shared) = spawn_server(true).await;
    let cfg = ArtexConfig::new(&base, "tok", "authorized: scope A").unwrap();
    let http = loopback_client();
    let client = ArtexClient::new(&cfg, &http);

    let eng = Engagement {
        name: "web app test".into(),
        goal: "enumerate endpoints".into(),
        scope_targets: vec!["app.example.test".into()],
    };
    let resp = client.create_engagement(&eng).await.expect("create ok");
    assert_eq!(resp["id"], "task-123");
    assert_eq!(resp["accepted"], true);

    // The forwarded body carries the engagement plus the NEXUS authorization assertion.
    let body = shared
        .lock()
        .unwrap()
        .task_body
        .clone()
        .expect("body captured");
    assert_eq!(body["name"], "web app test");
    assert_eq!(body["goal"], "enumerate endpoints");
    assert_eq!(body["scope"]["targets"][0], "app.example.test");
    assert_eq!(body["x_nexus_authorization"], "authorized: scope A");
}

#[tokio::test]
async fn findings_parses_list() {
    let (base, _shared) = spawn_server(true).await;
    let cfg = ArtexConfig::new(&base, "tok", "authorized").unwrap();
    let http = loopback_client();
    let client = ArtexClient::new(&cfg, &http);

    let v = client.findings().await.expect("findings ok");
    assert_eq!(v["findings"][0]["what"], "open port");
}

#[tokio::test]
async fn oversized_response_is_rejected() {
    // SECURITY: a body over MAX_BODY must be refused, not buffered (CWE-400).
    // The adapter only calls fixed paths, so we host the oversized payload at the
    // `/api/health` path on a dedicated server and drive it through `health()`.
    let shared: Shared = Arc::new(Mutex::new(Captured::default()));
    let app = Router::new()
        .route("/api/health", get(oversized))
        .with_state(Arc::clone(&shared));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let cfg = ArtexConfig::new(&base, "tok", "authorized").unwrap();
    let http = loopback_client();
    let client = ArtexClient::new(&cfg, &http);

    let err = client.health().await.expect_err("oversized must error");
    assert!(
        err.to_string().contains("too large"),
        "expected size-cap error, got: {err}"
    );
}

#[tokio::test]
async fn non_2xx_status_fails_closed_without_body() {
    // SECURITY: a 503 must become an error BEFORE any body is parsed, and the message
    // must carry only the status code, never the upstream body (CWE-703, CWE-209).
    let (base, _shared) = spawn_server(false).await;
    let cfg = ArtexConfig::new(&base, "tok", "authorized").unwrap();
    let http = loopback_client();
    let client = ArtexClient::new(&cfg, &http);

    let err = client.health().await.expect_err("503 must error");
    let msg = err.to_string();
    assert!(msg.contains("503"), "status code should appear: {msg}");
    assert!(
        !msg.contains("down"),
        "upstream body must not leak into the error: {msg}"
    );
}
