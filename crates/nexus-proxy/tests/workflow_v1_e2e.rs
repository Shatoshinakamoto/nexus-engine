// =============================================================================
// File: crates/nexus-proxy/tests/workflow_v1_e2e.rs
// Purpose: End-to-end HTTP router tests covering WFR-4 (authenticated principals
//          with SHA-256 token digests, revocation, expiry, project/policy scope,
//          cross-tenant isolation), WFR-5 (claim/renew/revoke/expire), WFR-6
//          (active-tenant quota, cancel & 409 conflict), WFR-7 (tenant-isolated
//          artifacts, digest/traversal/cross-tenant checks & purge), and WFR-9
//          (strictly bound single-use approvals & passed/failed/skipped/not_run
//          verification verdicts). A second test runs a two-task job from the first
//          claim to "succeeded" and tries every shortcut on the way.
// Security controls:
//   - Authenticated principal tokens stored as SHA-256 digests (CWE-287, NIST IA-2).
//   - Cross-tenant isolation and revocation/expiry enforcement (CWE-639, CWE-284, OWASP A01).
//   - Project and policy scope of the STORED job, owner-only routes, leases bound to the caller,
//     approvals by somebody else than the worker (CWE-639, NIST AC-3 / AC-5).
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
    let worker_hash = sha256_hex(b"worker-secret-token");
    let carol_hash = sha256_hex(b"carol-secret-token");
    json!([
        {
            "principal": "worker:one",
            "token_sha256": worker_hash,
            "tenants": ["tenant:alpha"],
            "projects": ["project:one"],
            "policy_snapshots": ["policy:v1"]
        },
        {
            "principal": "user:carol",
            "token_sha256": carol_hash,
            "tenants": ["tenant:alpha"],
            "projects": ["project:three"]
        },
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

    // --- WFR-6: capability gate — a worker that does not declare the task's required capability is
    // refused with 403 and nothing is claimed, so the task stays ready for a capable worker. ---
    let (st, refused) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/claim",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "attempt_id": "att:cap",
            "worker_id": "worker:alpha-1",
            "lease_id": "lease:cap",
            "lease_ttl_ms": 5000,
            "worker_capabilities": [],
            "event_id": "evt:claim-cap"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "no capability declared: {refused}");

    // --- WFR-5: Durable lease claim / duplicate claim 409 / renew / revoke / expire / reclaim & complete ---
    // The task requires "filesystem.read": the claimer must declare that capability to be granted the
    // lease (WFR-6 capability gate). The 5000ms TTL is well under the max lease of 3.6M ms; the task's
    // 10s budget is enforced by the worker's own runtime policy (WFR-8), not by the gateway claim gate.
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
            "lease_ttl_ms": 5000,
            "worker_capabilities": ["filesystem.read"],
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

    // Renew succeeds, with the proof the claim answer signed (WFR-5: without it, or with a forged
    // one, the renewal is refused — a read-only id is not enough to extend a lease).
    let renew = |proof: &str| {
        json!({
            "tenant_id": "tenant:alpha",
            "attempt_id": "att:1",
            "worker_id": "worker:alpha-1",
            "lease_id": "lease:1",
            "lease_proof": proof,
            "lease_ttl_ms": 45000,
            "event_id": "evt:renew-1"
        })
    };
    // Renew succeeds, with the proof the claim answer signed.
    let proof1 = claim1["lease_proof"].as_str().expect("claim1 carries the proof");
    let (st, ren) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/renew",
        Some("alice-secret-token"),
        None,
        Some(renew(proof1)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ren={ren}");
    assert_eq!(ren["renewed"], true);
    // Without the proof the renewal is refused; with a forged one too (CWE-353).
    let mut no_proof = renew("");
    no_proof["event_id"] = json!("evt:renew-no-proof");
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/renew",
        Some("alice-secret-token"),
        None,
        Some(no_proof),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "empty proof is refused");
    let mut forged = renew(&"0".repeat(64));
    forged["event_id"] = json!("evt:renew-forged");
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/renew",
        Some("alice-secret-token"),
        None,
        Some(forged),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "forged proof is refused");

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

    // Renew after revoke returns 409 Conflict, with the genuine proof too: a revoked lease is dead
    // even if its proof still matches the row the revoke changed.
    let mut renew_after_revoke = renew(proof1);
    renew_after_revoke["event_id"] = json!("evt:renew-after-revoke");
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/tasks/task:step-1/renew",
        Some("alice-secret-token"),
        None,
        Some(renew_after_revoke),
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

    // --- WFR-9: an approval that fits no task is refused, and a verdict word must be known ---
    let (st, body) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:e2e-alpha-1/approvals",
        Some("alice-secret-token"),
        None,
        Some(json!({
            "tenant_id": "tenant:alpha",
            "approval_id": "appr:1",
            "operation": "tool.run",
            "args_digest_hex": sha256_hex(b"{\"cmd\":\"cargo test\"}"),
            "target": "crate:nexus-proxy",
            "ttl_ms": 60000,
            "event_id": "evt:appr-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    for (outcome, expected) in [
        ("skipped", StatusCode::CREATED),
        ("not_run", StatusCode::CREATED),
        // Alice held the lease of this task before it was revoked, and the task is not finished.
        ("passed", StatusCode::BAD_REQUEST),
        ("failed", StatusCode::BAD_REQUEST),
        ("maybe", StatusCode::BAD_REQUEST),
    ] {
        let (st, body) = send_json(
            &app,
            Method::POST,
            "/v1/nexus/workflows/job:e2e-alpha-1/verify",
            Some("alice-secret-token"),
            None,
            Some(json!({
                "tenant_id": "tenant:alpha",
                "verification_id": format!("ver:{outcome}"),
                "task_id": "task:step-1",
                "outcome": outcome,
                "summary": format!("verdict {outcome}"),
                "evidence_sha256": digest,
                "event_id": format!("evt:ver-{outcome}")
            })),
        )
        .await;
        assert_eq!(st, expected, "outcome={outcome} body={body}");
    }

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

/// `POST path` with the token of `who`, and the tenant that every body names.
async fn post(app: &Router, who: &str, path: &str, mut body: Value) -> (StatusCode, Value) {
    body["tenant_id"] = json!("tenant:alpha");
    let token = format!("{who}-secret-token");
    let token = if who == "operator" {
        "mgmt-operator-token"
    } else {
        &token
    };
    send_json(
        app,
        Method::POST,
        &format!("/v1/nexus/workflows/{path}"),
        Some(token),
        None,
        Some(body),
    )
    .await
}

/// Body of a claim, renewal or completion of attempt `n`, with no worker capabilities declared.
fn lease(n: u32, event: &str) -> Value {
    lease_with_caps(n, event, &[])
}

/// Body of a claim, renewal or completion of attempt `n`, declaring the worker capabilities `caps`.
/// WFR-6: claims now carry the capabilities the worker says it has; the ledger compares them with
/// the task's `required_capabilities` before granting a lease.
fn lease_with_caps(n: u32, event: &str, caps: &[&str]) -> Value {
    json!({
        "attempt_id": format!("att:{n}"),
        "worker_id": "worker-label",
        "lease_id": format!("lease:{n}"),
        "lease_ttl_ms": 5000,
        "worker_capabilities": caps,
        "event_id": event,
    })
}

/// One job from the first claim to "succeeded", with every shortcut tried on the way.
#[tokio::test]
async fn a_job_reaches_succeeded_only_through_lease_approval_and_verdict() {
    let _lock = ENV_LOCK.lock().await;
    let principals = build_principals_json();
    let _env = EnvGuard::set(&[
        ("NEXUS_MANAGEMENT_TOKEN", Some("mgmt-operator-token")),
        ("NEXUS_WORKFLOW_PRINCIPALS", Some(&principals)),
    ]);
    let (app, _store) = test_state();
    let mut job = sample_job(
        "job:full",
        "tenant:alpha",
        "user:alice",
        "project:one",
        "policy:v1",
    );
    let mut second = job["tasks"][0].clone();
    second["task_id"] = json!("task:step-2");
    second["kind"] = json!("repository.write");
    second["side_effect_class"] = json!("write");
    second["depends_on"] = json!(["task:step-1"]);
    job["tasks"].as_array_mut().unwrap().push(second);
    // The operator token works although a principal list is set.
    let (st, body) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows",
        Some("mgmt-operator-token"),
        None,
        Some(job),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");

    // Carol is in the same tenant but not in this project: nothing about the job is open to her.
    for path in ["job:full", "job:full/events"] {
        let (st, _) = send_json(
            &app,
            Method::GET,
            &format!("/v1/nexus/workflows/{path}?tenant_id=tenant:alpha"),
            Some("carol-secret-token"),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path}");
    }
    let (st, _) = post(
        &app,
        "carol",
        "job:full/tasks/task:step-1/claim",
        lease(9, "evt:c9"),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // The worker may work on the job, but not cancel it or approve for it.
    let (st, _) = post(
        &app,
        "worker",
        "job:full/cancel",
        json!({"event_id": "evt:x1"}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // First task: read only, no approval. Only the caller that claimed it can finish it, and it carries
    // the signed lease proof the claim returned.
    let (st, body) = post(
        &app,
        "worker",
        "job:full/tasks/task:step-1/claim",
        lease_with_caps(1, "evt:c1", &["filesystem.read"]),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    // WFR-5: renew/complete need the proof that the claim signed; nobody else has it.
    let proof1 = body["lease_proof"].as_str().expect("the claim signs a proof");
    assert!(!proof1.is_empty(), "proof is hex, not empty");
    let mut done = lease(1, "evt:d1");
    done["succeeded"] = json!(true);
    done["lease_proof"] = json!(proof1);
    let (st, _) = post(
        &app,
        "alice",
        "job:full/tasks/task:step-1/complete",
        done.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, body) = post(&app, "worker", "job:full/tasks/task:step-1/complete", done).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Second task: now ready, and the status route says what an approval has to name.
    let status = |app: Router| async move {
        send_json(
            &app,
            Method::GET,
            "/v1/nexus/workflows/job:full?tenant_id=tenant:alpha",
            Some("alice-secret-token"),
            None,
            None,
        )
        .await
        .1
    };
    let run = status(app.clone()).await;
    assert_eq!(run["status"], "running");
    let task = &run["tasks"][1];
    assert_eq!(task["status"], "ready", "{run}");
    assert_eq!(task["needs_approval"], true);
    let approval = json!({
        "approval_id": "appr:1",
        "operation": task["kind"],
        "args_digest_hex": task["task_sha256"],
        "target": task["task_id"],
        "ttl_ms": 60000,
        "event_id": "evt:a1"
    });
    let claim_path = "job:full/tasks/task:step-2/claim";
    let (st, _) = post(&app, "worker", claim_path, lease_with_caps(2, "evt:c2", &["filesystem.read"])).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "no approval");
    let (st, _) = post(&app, "worker", "job:full/approvals", approval.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "the worker cannot approve");
    let (st, body) = post(&app, "alice", "job:full/approvals", approval).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let mut with_approval = lease_with_caps(2, "evt:c2", &["filesystem.read"]);
    with_approval["approval_id"] = json!("appr:1");
    let (st, _) = post(&app, "alice", claim_path, with_approval.clone()).await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "the approver cannot be the worker"
    );
    let (st, body) = post(&app, "worker", claim_path, with_approval).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let proof2 = body["lease_proof"].as_str().expect("the claim signs a proof");
    let mut done = lease(2, "evt:d2");
    done["succeeded"] = json!(true);
    done["lease_proof"] = json!(proof2);
    let (st, _) = post(&app, "worker", "job:full/tasks/task:step-2/complete", done).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status(app.clone()).await["status"], "verifying");

    // The verdict: not by the worker, and not without evidence that is in the job.
    let report = b"42 tests passed";
    let verdict = |n: u32| {
        json!({
            "verification_id": format!("ver:{n}"),
            "outcome": "passed",
            "summary": "checked by hand",
            "evidence_sha256": sha256_hex(report),
            "event_id": format!("evt:v{n}")
        })
    };
    let (st, _) = post(&app, "alice", "job:full/verify", verdict(1)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "no such evidence");
    let (st, body) = post(
        &app,
        "worker",
        "job:full/artifacts",
        json!({
            "artifact_id": "art:report",
            "produced_by_task_id": "task:step-2",
            "filename": "report.txt",
            "payload_hex": hex::encode(report),
            "sha256_hex": sha256_hex(report),
            "ttl_ms": 60000,
            "event_id": "evt:art"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let (st, _) = post(&app, "worker", "job:full/verify", verdict(2)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "the worker cannot judge");
    let (st, body) = post(&app, "alice", "job:full/verify", verdict(3)).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(status(app.clone()).await["status"], "succeeded");

    // The event log names the authenticated callers and gives no lease id away.
    let (_, events) = send_json(
        &app,
        Method::GET,
        "/v1/nexus/workflows/job:full/events?tenant_id=tenant:alpha",
        Some("alice-secret-token"),
        None,
        None,
    )
    .await;
    let events = events["events"].as_array().unwrap();
    assert!(events
        .iter()
        .all(|e| !e["payload_json"].as_str().unwrap().contains("lease:")));
    let actor_of = |kind: &str| {
        events
            .iter()
            .find(|e| e["event_type"] == kind)
            .map(|e| e["actor_id"].clone())
    };
    assert_eq!(actor_of("task.claimed"), Some(json!("worker:one")));
    assert_eq!(actor_of("approval.granted"), Some(json!("user:alice")));
    assert_eq!(
        actor_of("job.succeeded"),
        Some(json!("system:workflow-ledger"))
    );
}

// =============================================================================
// WFR-6 scheduler dispatch loop through the HTTP router.
//
// The scheduler owns attempt/lease ids and asks the ledger for a lease. It must get the lease and its proof
// back (the worker needs the proof to renew/finish), must be idempotent when re-dispatching the same attempt,
// and must report the queue for backpressure. 409 is the normal "wait, try again" answer.
// Security: the scheduler route is tenant/project/policy authorized like the rest of the control plane
// (JobRight::Member) and the lease proof is never written to an event payload (CWE-353, CWE-863).
// =============================================================================
#[tokio::test]
async fn wfr6_scheduler_claim_is_idempotent_and_reports_queue() {
    let _lock = ENV_LOCK.lock().await;
    let principals = build_principals_json();
    let _env = EnvGuard::set(&[
        ("NEXUS_MANAGEMENT_TOKEN", Some("mgmt-operator-token")),
        ("NEXUS_WORKFLOW_PRINCIPALS", Some(&principals)),
    ]);

    let (app, _store) = test_state();
    let job = sample_job("job:s-1", "tenant:alpha", "user:alice", "project:one", "policy:v1");
    let (st, created) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows",
        Some("alice-secret-token"),
        None,
        Some(job.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{created}");
    assert_eq!(created["status"], "queued");

    let claim_body = |attempt: &str, lease: &str, retry_of: Option<&str>, evt: &str| {
        let mut body = json!({
            "tenant_id": "tenant:alpha",
            "task_id": "task:step-1",
            "attempt_id": attempt,
            "worker_id": "worker:alpha-1",
            "worker_instance": "inst-1",
            "lease_id": lease,
            "lease_ttl_ms": 30000,
            "worker_capabilities": ["filesystem.read"],
            "event_id": evt
        });
        if let Some(r) = retry_of {
            body["retry_of"] = json!(r);
        }
        body
    };

    // First dispatch: the worker principal gets the lease and the proof.
    let (st, first) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:s-1/scheduler/claim",
        Some("worker-secret-token"),
        None,
        Some(claim_body("att:s1", "lease:s1", None, "evt:s1")),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "first={first}");
    assert_eq!(first["leased"], true);
    assert_eq!(first["retried"], false);
    let proof = first["lease_proof"].as_str().expect("scheduler claim carries the proof");
    assert_eq!(first["attempt_id"], "att:s1");
    assert_eq!(first["lease_id"], "lease:s1");

    // Re-dispatch the same attempt: the same proof comes back, retried=true, no new attempt.
    let (st, again) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:s-1/scheduler/claim",
        Some("worker-secret-token"),
        None,
        Some(claim_body("att:s1", "lease:s1", Some("att:s1"), "evt:s1b")),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "again={again}");
    assert_eq!(again["lease_proof"], proof, "the same proof, not a new one");
    assert_eq!(again["retried"], true);
    assert_eq!(again["attempt_id"], "att:s1");

    // A different attempt id for the same task is refused: it is leased.
    let (st, busy) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:s-1/scheduler/claim",
        Some("worker-secret-token"),
        None,
        Some(claim_body("att:s2", "lease:s2", None, "evt:s2")),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "busy={busy}");

    // The queue snapshot: the one ready task is now in flight, nothing ready, one active run.
    let (st, queue) = send_json(
        &app,
        Method::GET,
        "/v1/nexus/workflows/job:s-1/scheduler/queue",
        Some("worker-secret-token"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "queue={queue}");
    assert_eq!(queue["run_status"], "running");
    assert!(queue["ready"].as_array().unwrap().is_empty());
    assert_eq!(queue["in_progress"], 1);
    assert!(queue["active_runs"].as_i64().unwrap() >= 1);

    // The proof never enters the event log.
    let (_, events) = send_json(
        &app,
        Method::GET,
        "/v1/nexus/workflows/job:s-1/events?tenant_id=tenant:alpha",
        Some("alice-secret-token"),
        None,
        None,
    )
    .await;
    let events = events["events"].as_array().unwrap();
    assert!(events
        .iter()
        .all(|e| !e["payload_json"].as_str().unwrap().contains(proof)));
    assert!(events.iter().all(|e| !e["payload_json"]
        .as_str()
        .unwrap()
        .contains("lease:s1")));

    // Another principal from a different tenant cannot claim the job.
    let (st, denied) = send_json(
        &app,
        Method::POST,
        "/v1/nexus/workflows/job:s-1/scheduler/claim",
        Some("bob-secret-token"),
        None,
        Some(claim_body("att:s3", "lease:s3", None, "evt:s3")),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "denied={denied}");
}
