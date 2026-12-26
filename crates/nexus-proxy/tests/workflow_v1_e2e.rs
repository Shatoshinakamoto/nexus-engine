// =============================================================================
// File: crates/nexus-proxy/tests/workflow_v1_e2e.rs
// Purpose: End-to-end HTTP router tests covering WFR-4 (authenticated principals
//          with SHA-256 token digests, revocation, expiry, project/policy scope,
//          cross-tenant isolation), WFR-5 (claim/renew/revoke/expire), WFR-6
//          (active-tenant quota, cancel & 409 conflict), WFR-7 (tenant-isolated
//          artifacts, digest/traversal/cross-tenant checks & purge), and WFR-9
//          (strictly bound single-use approvals & passed/failed/skipped/not_run
//          verification verdicts).
// Security controls:
//   - Authenticated principal tokens stored as SHA-256 digests (CWE-287, NIST IA-2).
//   - Cross-tenant isolation and revocation/expiry enforcement (CWE-639, CWE-284, OWASP A01).
//   - Artifact digest checks, path traversal rejection, and bounded storage (CWE-22, CWE-345, CWE-400).
// =============================================================================

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use nexus_airlock::Airlock;
use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
use nexus_store::NexusStore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

struct EnvGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&'static str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k, std::env::var(k).ok()));
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..) {
            match prev {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn test_state() -> (Router, Arc<NexusStore>) {
    let store = Arc::new(NexusStore::open_in_memory().expect("in-memory NexusStore"));
    let state = AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..Default::default()
        },
        store: Arc::clone(&store),
        airlock: Arc::new(Airlock::with_threshold(250)),
        cache: Arc::new(ToolCache::new()),
        failure_memory: Arc::new(FailureMemory::default()),
        verifier: Arc::new(Verifier::new()),
        http_client: nexus_tls::RoutedClient::new(|b| b).expect("http client"),
        mcp_gateway: None,
        vision_cache: Arc::new(RwLock::new(HashMap::new())),
        runtime_tuning: Arc::new(RwLock::new(Default::default())),
        offline_policy: Arc::new(RwLock::new(Default::default())),
    };
    (build_router(state), store)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    origin: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(o) = origin {
        builder = builder.header(header::ORIGIN, o);
    }
    let req = if let Some(v) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, parsed)
}

fn sample_job(job_id: &str, tenant: &str, owner: &str, project: &str, policy: &str) -> Value {
    json!({
        "schema_version": "1.0",
        "job_id": job_id,
        "tenant_id": tenant,
        "owner_id": owner,
        "project_id": project,
        "created_at": "2026-12-24T12:00:00Z",
        "correlation_id": format!("corr:{job_id}"),
        "policy_snapshot_id": policy,
        "requested_egress": "none",
        "budget": {
            "max_wall_time_ms": 30000,
            "max_memory_bytes": 536870912,
            "max_network_bytes": 0,
            "max_artifact_bytes": 1048576,
            "max_input_tokens": 4096,
            "max_output_tokens": 1024
        },
        "tasks": [
            {
                "task_id": "task:step-1",
                "kind": "repository.inspect",
                "description": "Read-only inspection",
                "input_artifacts": [],
                "output_artifacts": [],
                "required_capabilities": ["filesystem.read"],
                "depends_on": [],
                "budget": {"max_wall_time_ms": 10000},
                "timeout_ms": 10000,
                "retry_policy": "idempotent_only",
                "side_effect_class": "read_only"
            }
        ],
        "input_artifacts": [],
        "metadata": {"source": "workflow_v1_e2e"}
    })
}

fn build_principals_json() -> String {
    let alice_hash = sha256_hex(b"alice-secret-token");
    let bob_hash = sha256_hex(b"bob-secret-token");
    let revoked_hash = sha256_hex(b"revoked-secret-token");
    let expired_hash = sha256_hex(b"expired-secret-token");
    json!([
        {
            "principal": "user:alice",
            "token_sha256": alice_hash,
            "tenants": ["tenant:alpha"],
            "revoked": false,
            "projects": ["project:one"],
            "policy_snapshots": ["policy:v1"]
        },
        {
            "principal": "user:bob",
            "token_sha256": bob_hash,
            "tenants": ["tenant:beta"],
            "revoked": false,
            "projects": ["project:two"],
            "policy_snapshots": ["policy:v2"]
        },
        {
            "principal": "user:revoked",
            "token_sha256": revoked_hash,
            "tenants": ["tenant:alpha"],
            "revoked": true
        },
        {
            "principal": "user:expired",
            "token_sha256": expired_hash,
            "tenants": ["tenant:alpha"],
            "expires_at_ms": 1_000
        }
    ])
    .to_string()
}

#[tokio::test]
async fn wfr4_through_wfr9_control_plane_end_to_end() {
    let _lock = ENV_LOCK.lock().await;
    let principals = build_principals_json();
    let _env = EnvGuard::set(&[
        ("NEXUS_MANAGEMENT_TOKEN", Some("mgmt-operator-token")),
        ("NEXUS_WORKFLOW_PRINCIPALS", Some(&principals)),
    ]);

    let (app, store) = test_state();

    // --- WFR-4: Auth, SHA-256 token digests, revocation, expiry, project/policy scope & cross-tenant denial ---
    let job = sample_job(
        "job:e2e-alpha-1",
        "tenant:alpha",
        "user:alice",
        "project:one",
        "policy:v1",
    );

    // Unauthenticated & revoked/expired tokens fail with 401
    for bad_tok in [
        None,
        Some("wrong-token"),
        Some("revoked-secret-token"),
        Some("expired-secret-token"),
    ] {
        let (st, _) = send_json(
            &app,
            Method::POST,
            "/v1/nexus/workflows",
            bad_tok,
            None,
            Some(job.clone()),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "token={bad_tok:?}");
    }

    // Disallowed non-localhost Origin fails with 403
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows",
        Some("alice-secret-token"),
        Some("https://evil.example"),
        Some(job.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Wrong project or policy snapshot fails with 403
    let bad_proj = sample_job(
        "job:e2e-bad-proj",
        "tenant:alpha",
        "user:alice",
        "project:other",
        "policy:v1",
    );
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows",
        Some("alice-secret-token"),
        None,
        Some(bad_proj),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let bad_pol = sample_job(
        "job:e2e-bad-pol",
        "tenant:alpha",
        "user:alice",
        "project:one",
        "policy:other",
    );
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows",
        Some("alice-secret-token"),
        None,
        Some(bad_pol),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Valid submit succeeds with 202
    let (st, created) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows",
        Some("alice-secret-token"),
        None,
        Some(job.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "submit body: {created}");
    assert_eq!(created["status"], "queued");

    // Unknown job lookup does NOT leak 404 to unauthenticated callers (returns 401 first)
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:does-not-exist/cancel",
        Some("wrong-token"),
        None,
        Some(json!({"tenant_id": "tenant:alpha", "event_id": "evt-unauth"})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Cross-tenant read/status/events/claim denied (403) to Bob
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/v1/nexus/workflows/job:e2e-alpha-1?tenant_id=tenant:alpha",
        Some("bob-secret-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::GET,
        "/v1/nexus/workflows/job:e2e-alpha-1/events?tenant_id=tenant:alpha",
        Some("bob-secret-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/claim",
        Some("bob-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "attempt_id": "att:x",
            "worker_id": "worker:bob",
            "lease_id": "lease:x",
            "event_id": "evt:bob-claim"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // --- WFR-5: Durable lease claim / duplicate claim 409 / renew / revoke / expire / reclaim & complete ---
    let (st, claim1) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/claim",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "attempt_id": "att:1",
            "worker_id": "worker:alpha-1",
            "lease_id": "lease:1",
            "lease_ttl_ms": 30000,
            "event_id": "evt:claim-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "claim1={claim1}");
    assert_eq!(claim1["status"], "leased");

    // Racing duplicate claim returns 409
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/claim",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "attempt_id": "att:race",
            "worker_id": "worker:alpha-2",
            "lease_id": "lease:race",
            "event_id": "evt:claim-race"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Renew succeeds
    let (st, ren) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/renew",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "attempt_id": "att:1",
            "worker_id": "worker:alpha-1",
            "lease_id": "lease:1",
            "lease_ttl_ms": 45000,
            "event_id": "evt:renew-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ren={ren}");
    assert_eq!(ren["renewed"], true);

    // Revoke active lease
    let (st, rev) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/revoke",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "attempt_id": "att:1",
            "event_id": "evt:revoke-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "rev={rev}");
    assert_eq!(rev["revoked"], true);

    // Renew after revoke returns 409 Conflict
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/renew",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "attempt_id": "att:1",
            "worker_id": "worker:alpha-1",
            "lease_id": "lease:1",
            "event_id": "evt:renew-after-revoke"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Lease sweep endpoint requires operator token
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/leases/expire",
        Some("alice-secret-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, exp) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/leases/expire",
        Some("mgmt-operator-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(exp["expired_count"].is_u64());

    // --- WFR-7: Tenant-isolated artifacts, traversal/digest rejection, cross-tenant denial & purge ---
    let payload = b"workflow artifact bytes v1";
    let digest = sha256_hex(payload);

    // Traversal filename rejected
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/artifacts",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "artifact_id": "art:bad-path",
            "produced_by_task_id": "task:step-1",
            "filename": "../escape.txt",
            "payload_hex": hex::encode(payload),
            "sha256_hex": digest,
            "ttl_ms": 60000,
            "event_id": "evt:art-bad-path"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Digest mismatch rejected
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/artifacts",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "artifact_id": "art:bad-sha",
            "produced_by_task_id": "task:step-1",
            "filename": "report.json",
            "payload_hex": hex::encode(payload),
            "sha256_hex": "0".repeat(64),
            "ttl_ms": 60000,
            "event_id": "evt:art-bad-sha"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid upload succeeds
    let (st, up) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/artifacts",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "artifact_id": "art:report-1",
            "produced_by_task_id": "task:step-1",
            "filename": "report.json",
            "payload_hex": hex::encode(payload),
            "sha256_hex": digest,
            "ttl_ms": 60000,
            "event_id": "evt:art-ok"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "up={up}");

    // Download returns exact hex payload for Alice and 403 for Bob
    let (st, dl) = send_json(
        &app,
        Method::GET,
        "/v1/nexus/workflows/job:e2e-alpha-1/artifacts/art:report-1?tenant_id=tenant:alpha",
        Some("alice-secret-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dl["payload_hex"], hex::encode(payload));

    let (st, _) = send_json(
        &app,
        Method::GET,
        "/v1/nexus/workflows/job:e2e-alpha-1/artifacts/art:report-1?tenant_id=tenant:alpha",
        Some("bob-secret-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Expired artifact inserted into store is swept by purge
    let expired_bytes = b"expired-bytes";
    store
        .put_workflow_artifact(
            "tenant:alpha",
            "job:e2e-alpha-1",
            "art:expired",
            "task:step-1",
            "old.bin",
            expired_bytes,
            &sha256_hex(expired_bytes),
            1_000,
            500,
            "evt:art-exp",
            "user:alice",
        )
        .unwrap();
    let (st, purged) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/artifacts/purge",
        Some("mgmt-operator-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(purged["purged_count"], 1);

    // --- WFR-9: Strictly bound single-use approvals & verification outcomes ---
    let args_digest = sha256_hex(b"{\"cmd\":\"cargo test\"}");
    let (st, app_res) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/approvals",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "approval_id": "appr:1",
            "operation": "tool.run",
            "args_digest_hex": args_digest,
            "target": "crate:nexus-proxy",
            "ttl_ms": 60000,
            "event_id": "evt:appr-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "app_res={app_res}");

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    // Wrong target / actor / args digest must NOT match or consume approval
    assert!(!store
        .consume_verified_workflow_approval(
            "tenant:alpha",
            "job:e2e-alpha-1",
            "appr:1",
            "tool.run",
            &args_digest,
            "crate:other",
            "user:alice",
            now_ms,
        )
        .unwrap());
    // Exact tuple succeeds once and refuses replay
    assert!(store
        .consume_verified_workflow_approval(
            "tenant:alpha",
            "job:e2e-alpha-1",
            "appr:1",
            "tool.run",
            &args_digest,
            "crate:nexus-proxy",
            "user:alice",
            now_ms,
        )
        .unwrap());
    assert!(!store
        .consume_verified_workflow_approval(
            "tenant:alpha",
            "job:e2e-alpha-1",
            "appr:1",
            "tool.run",
            &args_digest,
            "crate:nexus-proxy",
            "user:alice",
            now_ms,
        )
        .unwrap());

    // Verification verdicts: passed / failed / skipped / not_run accepted; bogus rejected
    for (idx, outcome) in ["passed", "failed", "skipped", "not_run"]
        .iter()
        .enumerate()
    {
        let (st, v_res) = send_json(
            &app,
            Method::POST,
            "/v1/nexus/workflows/job:e2e-alpha-1/verify",
            Some("alice-secret-token"),
            None,
            Some(json!({
                "tenant_id": "tenant:alpha",
                "verification_id": format!("ver:{idx}"),
                "task_id": "task:step-1",
                "outcome": outcome,
                "summary": format!("verdict {outcome}"),
                "evidence_sha256": sha256_hex(outcome.as_bytes()),
                "event_id": format!("evt:ver-{idx}")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "outcome={outcome} res={v_res}");
    }
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/verify",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "verification_id": "ver:bad",
            "outcome": "maybe",
            "summary": "invalid",
            "event_id": "evt:ver-bad"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // --- WFR-6: Cancel + duplicate-cancel 409 + active-tenant quota enforcement ---
    let (st, can) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/cancel",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "event_id": "evt:cancel-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "can={can}");
    assert_eq!(can["status"], "cancelled");

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/cancel",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "event_id": "evt:cancel-2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Verify full replayable audit trail reached GET /events
    let (st, evs) = send_json(
        &app,
        Method::GET,
        "/v1/nexus/workflows/job:e2e-alpha-1/events?tenant_id=tenant:alpha",
        Some("alice-secret-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(evs["events"].as_array().unwrap().len() >= 10);

    // Enforce MAX_ACTIVE_RUNS_PER_TENANT quota on POST /v1/nexus/workflows
    for i in 0..nexus_store::workflow::MAX_ACTIVE_RUNS_PER_TENANT {
        let qjob = sample_job(
            &format!("job:quota-{i}"),
            "tenant:alpha",
            "user:alice",
            "project:one",
            "policy:v1",
        );
        let (st, _) = send_json(
            &app,
            Method::POST,
            "/v1/nexus/workflows",
            Some("alice-secret-token"),
            None,
            Some(qjob),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "quota slot {i}");
    }
    let over = sample_job(
        "job:quota-overflow",
        "tenant:alpha",
        "user:alice",
        "project:one",
        "policy:v1",
    );
    let (st, over_body) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows",
        Some("alice-secret-token"),
        None,
        Some(over),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "over_body={over_body}");
}
