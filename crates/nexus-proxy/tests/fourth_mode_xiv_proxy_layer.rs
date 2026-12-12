// =============================================================================
// File: crates/nexus-proxy/tests/fourth_mode_xiv_proxy_layer.rs
// Purpose: copy of the runtime layer tests for the grid routes served by nexus-proxy (airlock ingest, artifact slice, SQLite-NX db) -- contract tests for the Domain XIV
//   cross-cutting quality columns of the deep API grid (CAP-14861..CAP-16860): one test per quality, each
//   looping over every existing /v1/nexus/* endpoint of the 80-endpoint grid. Each quality is the opt-in
//   xiv_layer middleware (idempotency, dry run, signed receipts, budgets, traces) or the CAP-545 sla_contract
//   envelope; an endpoint's cell is ticked only when this loop proves the quality on that endpoint's real route.
// Inputs/outputs: an in-process router on 127.0.0.1:0 with a management token; no network beyond loopback.
// Trust boundaries: management token required (CWE-306); layer inputs are caller headers (CWE-20).
// Security controls verified: NIST SC-13 / AU-10 (receipts), SI-10 (input validation), SC-5 (budgets), CWE-400.
// Dependencies: reqwest, ring (public-key verify), sha2, hex, tokio (all already dev/runtime deps).
// =============================================================================
use ring::signature::{KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};

const TOKEN: &str = "fmv-xiv-layer-token";
/// (grid endpoint index, method, path with `{id}` placeholders) for every grid endpoint that exists as a route.
const ENDPOINTS: &[(usize, &str, &str)] = &[
    (53, "POST", "/v1/nexus/db/twin/index"),
    (54, "POST", "/v1/nexus/db/twin/impact"),
    (55, "POST", "/v1/nexus/db/query"),
    (56, "POST", "/v1/nexus/db/bitemporal"),
    (57, "POST", "/v1/nexus/db/migrate-dryrun"),
    (58, "POST", "/v1/nexus/airlock/ingest"),
    (59, "GET", "/v1/nexus/artifacts/{id}/slice"),
    (60, "GET", "/v1/nexus/artifacts/{id}/exists"),
    (61, "POST", "/v1/nexus/mcp/tools/route"),
    (62, "POST", "/v1/nexus/mcp/tools/pin"),
    (63, "POST", "/v1/nexus/mcp/tools/pipe"),
    (64, "POST", "/v1/nexus/mcp/wasi/synthesize"),
];

/// Cell id of quality column `q` (1..=25) on grid endpoint `idx`.
#[allow(dead_code)]
fn cell(idx: usize, q: usize) -> usize {
    14861 + idx * 25 + (q - 1)
}

fn client_key(seed: u8) -> ring::signature::Ed25519KeyPair {
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// Signs a request the way `x-nexus-client-sig` expects; returns the header triple.
fn client_headers(
    kp: &ring::signature::Ed25519KeyPair,
    m: &str,
    path: &str,
    body: &[u8],
    ts: i64,
) -> Vec<(String, String)> {
    let msg = format!(
        "nxc1\n{m}\n{path}\n{ts}\n{}",
        hex::encode(Sha256::digest(body))
    );
    vec![
        (
            "x-nexus-client-key".into(),
            hex::encode(kp.public_key().as_ref()),
        ),
        (
            "x-nexus-client-sig".into(),
            hex::encode(kp.sign(msg.as_bytes()).as_ref()),
        ),
        ("x-nexus-client-ts".into(), ts.to_string()),
    ]
}

async fn server(_tag: &str) -> (String, ()) {
    use nexus_airlock::Airlock;
    use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
    use nexus_store::NexusStore;
    // Budget buckets: 5 tokens, no refill, so exhaustion is deterministic. Env is read when the router is built.
    std::env::set_var(
        "NEXUS_XIV_CLIENT_KEYS",
        hex::encode(client_key(7).public_key().as_ref()),
    );
    std::env::set_var("NEXUS_XIV_BUDGET_CAP", "5");
    std::env::set_var("NEXUS_XIV_BUDGET_REFILL_PER_S", "0");
    std::env::set_var("NEXUS_MANAGEMENT_TOKEN", TOKEN);
    std::env::set_var("NEXUS_SQLITE_NX", "1");
    std::env::set_var("NEXUS_MCP_NX", "1");
    // Quality 22: operator hooks installed the production way (NEXUS_XIV_HOOKS file list read when the router is built).
    std::env::set_var("NEXUS_XIV_HOOKS", hook_files());
    let state = AppState {
        config: ProxyConfig {
            mock_ollama: true,
            ..ProxyConfig::default()
        },
        store: std::sync::Arc::new(NexusStore::open_in_memory().unwrap()),
        airlock: std::sync::Arc::new(Airlock::with_threshold(10)),
        cache: std::sync::Arc::new(ToolCache::new()),
        failure_memory: std::sync::Arc::new(FailureMemory::new()),
        verifier: std::sync::Arc::new(Verifier::new()),
        http_client: reqwest::Client::new(),
        mcp_gateway: None,
        vision_cache: Default::default(),
        runtime_tuning: Default::default(),
        offline_policy: Default::default(),
    };
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, ())
}

struct Reply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

fn url(base: &str, path: &str) -> String {
    format!(
        "{base}{}",
        path.replace("{id}", "probe1").replace("{job_id}", "probe1")
    )
}

async fn call(
    base: &str,
    method: &str,
    path: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    query: &str,
    auth: bool,
) -> Reply {
    let c = reqwest::Client::new();
    let u = format!("{}{}", url(base, path), query);
    let mut r = if method == "POST" {
        c.post(u)
            .header("content-type", "application/json")
            .body(body.to_vec())
    } else {
        c.get(u)
    };
    if auth {
        r = r.bearer_auth(TOKEN);
    }
    for (k, v) in extra {
        r = r.header(*k, *v);
    }
    let r = r.send().await.unwrap();
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    let body = r.bytes().await.unwrap().to_vec();
    Reply {
        status,
        headers,
        body,
    }
}

fn h<'a>(r: &'a Reply, k: &str) -> Option<&'a str> {
    r.headers.get(k).and_then(|v| v.to_str().ok())
}

fn body_for(method: &str) -> Vec<u8> {
    if method == "POST" {
        b"{}".to_vec()
    } else {
        Vec::new()
    }
}

async fn runs(base: &str) -> u64 {
    let r = call(base, "GET", "/v1/nexus/layer/stats", b"", &[], "", true).await;
    serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["handler_runs"]
        .as_u64()
        .unwrap()
}

/// CAP-16190 CAP-16215 CAP-16240 CAP-16315 CAP-16340 CAP-16265 CAP-16290 CAP-16365 CAP-16390 CAP-16415 CAP-16440 CAP-16465: Idempotency-Key deduplication and atomic replay cache on every existing grid endpoint: a retry with the same key and body returns the same status and bytes with `x-nexus-idempotent-replay: true` and the handler does not run a second time; POST endpoints refuse the same key with a different body (422); a malformed key is refused (400); without the key nothing is cached.
#[tokio::test]
async fn xiv_proxy_layer_idempotency_every_endpoint() {
    let (base, _dir) = server("idem").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let key = format!("k-{idx}");
        let body = body_for(m);
        let before = runs(&base).await;
        let a = call(&base, m, p, &body, &[("idempotency-key", &key)], "", true).await;
        let b = call(&base, m, p, &body, &[("idempotency-key", &key)], "", true).await;
        let after = runs(&base).await;
        if a.status >= 500 || h(&a, "x-nexus-layer") == Some("bypass-streaming") {
            bad.push(format!("{idx} {p}: status {} or streaming", a.status));
            continue;
        }
        let mut ok = h(&a, "x-nexus-idempotent-replay").is_none()
            && h(&b, "x-nexus-idempotent-replay") == Some("true")
            && a.status == b.status
            && a.body == b.body
            && after - before == 1;
        if *m == "POST" {
            let c = call(
                &base,
                m,
                p,
                br#"{"other":1}"#,
                &[("idempotency-key", &key)],
                "",
                true,
            )
            .await;
            ok &= c.status == 422
                && String::from_utf8_lossy(&c.body).contains("idempotency_key_reuse");
        }
        let e = call(
            &base,
            m,
            p,
            &body,
            &[("idempotency-key", "bad key with spaces")],
            "",
            true,
        )
        .await;
        ok &= e.status == 400;
        if !ok {
            bad.push(format!("{idx} {m} {p}"));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16192 CAP-16217 CAP-16242 CAP-16317 CAP-16267 CAP-16292 CAP-16392 CAP-16417 CAP-16442 CAP-16467: Dry-run preview mode (`?dry_run=true`) on every existing POST grid endpoint: the authenticated request is answered `200 {dry_run:true, executed:false}` with its size and SHA-256, the handler does not run (the handler counter does not change), invalid JSON is refused (400), and an unauthenticated dry run is refused (401) exactly when the real call is.
#[tokio::test]
async fn xiv_proxy_layer_dry_run_every_post_endpoint() {
    let (base, _dir) = server("dry").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS.iter().filter(|e| e.1 == "POST") {
        let before = runs(&base).await;
        let body = br#"{"probe":"dry"}"#;
        let a = call(&base, m, p, body, &[], "?dry_run=true", true).await;
        let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap_or_default();
        let sha = hex::encode(Sha256::digest(body));
        let b = call(&base, m, p, body, &[("x-nexus-dry-run", "1")], "", true).await;
        let bad_json = call(&base, m, p, b"{not json", &[], "?dry_run=true", true).await;
        let noauth = call(&base, m, p, body, &[], "?dry_run=true", false).await;
        // An open (non-management) route answers an unauthenticated dry run like the real call would; a protected one refuses it.
        let real_unauth = call(&base, m, p, b"{}", &[], "", false).await;
        let after = runs(&base).await;
        let want_unauth = if real_unauth.status == 401 { 401 } else { 200 };
        let ok = a.status == 200
            && v["dry_run"] == true
            && v["executed"] == false
            && v["request_sha256"] == sha.as_str()
            && v["path"]
                == p.replace("{id}", "probe1")
                    .replace("{job_id}", "probe1")
                    .as_str()
            && b.status == 200
            && after == before
            && bad_json.status == 400
            && noauth.status == want_unauth;
        if !ok {
            bad.push(format!(
                "{idx} {p}: {} {} {}",
                a.status, bad_json.status, noauth.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16189 CAP-16214 CAP-16239 CAP-16314 CAP-16339 CAP-16264 CAP-16289 CAP-16364 CAP-16389 CAP-16414 CAP-16439 CAP-16464 CAP-1807: Proof-carrying execution receipt header on every existing grid endpoint: with `x-nexus-receipt-request: 1` the answer carries an Ed25519 signature over method, path, status and the SHA-256 of the exact request and response bytes; the signature verifies against the advertised public key (checked here with an independent verifier) and fails for a changed response byte.
#[tokio::test]
async fn xiv_proxy_layer_receipt_every_endpoint() {
    let (base, _dir) = server("receipt").await;
    let mut bad = Vec::new();
    let mut key_seen: Option<String> = None;
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let a = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-receipt-request", "1")],
            "",
            true,
        )
        .await;
        let (Some(sig), Some(key)) = (h(&a, "x-nexus-receipt"), h(&a, "x-nexus-receipt-key"))
        else {
            bad.push(format!("{idx} {p}: no receipt (status {})", a.status));
            continue;
        };
        let sig = hex::decode(sig.trim_start_matches("nxr1.")).unwrap();
        let pk = hex::decode(key).unwrap();
        // The URL path the server saw: placeholders were substituted.
        let seen_path = p.replace("{id}", "probe1").replace("{job_id}", "probe1");
        let msg = format!(
            "nxr1\n{m}\n{seen_path}\n{}\n{}\n{}",
            a.status,
            hex::encode(Sha256::digest(&body)),
            hex::encode(Sha256::digest(&a.body))
        );
        let ok = UnparsedPublicKey::new(&ED25519, &pk)
            .verify(msg.as_bytes(), &sig)
            .is_ok();
        let tampered = format!(
            "nxr1\n{m}\n{seen_path}\n{}\n{}\n{}",
            a.status,
            hex::encode(Sha256::digest(&body)),
            hex::encode(Sha256::digest(b"changed"))
        );
        let rejects = UnparsedPublicKey::new(&ED25519, &pk)
            .verify(tampered.as_bytes(), &sig)
            .is_err();
        let same_key = key_seen.get_or_insert_with(|| key.to_string()) == key;
        if !(ok && rejects && same_key) {
            bad.push(format!("{idx} {p}: verify {ok} tamper-rejected {rejects}"));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16196 CAP-16221 CAP-16246 CAP-16321 CAP-16346 CAP-16271 CAP-16296 CAP-16371 CAP-16396 CAP-16421 CAP-16446 CAP-16471: Token-bucket budget accounting on every existing grid endpoint: a named budget (5 tokens, no refill in this test) admits exactly five calls with `x-nexus-budget-remaining` falling 4,3,2,1,0, refuses the sixth with 429 `budget_exhausted` and a `retry-after`, a call costing more than what is left is refused, budgets are independent per name, and an invalid cost is refused (400).
#[tokio::test]
async fn xiv_proxy_layer_budget_every_endpoint() {
    let (base, _dir) = server("budget").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let name = format!("b{idx}");
        let body = body_for(m);
        let mut left = Vec::new();
        for _ in 0..5 {
            let r = call(&base, m, p, &body, &[("x-nexus-budget", &name)], "", true).await;
            left.push(h(&r, "x-nexus-budget-remaining").unwrap_or("-").to_string());
        }
        let sixth = call(&base, m, p, &body, &[("x-nexus-budget", &name)], "", true).await;
        let other = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-budget", &format!("{name}-other"))],
            "",
            true,
        )
        .await;
        let pricey = call(
            &base,
            m,
            p,
            &body,
            &[
                ("x-nexus-budget", &format!("{name}-p")),
                ("x-nexus-cost", "6"),
            ],
            "",
            true,
        )
        .await;
        let badcost = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-budget", &name), ("x-nexus-cost", "0")],
            "",
            true,
        )
        .await;
        let ok = left == ["4", "3", "2", "1", "0"]
            && sixth.status == 429
            && h(&sixth, "retry-after").is_some()
            && String::from_utf8_lossy(&sixth.body).contains("budget_exhausted")
            && other.status != 429
            && pricey.status == 429
            && badcost.status == 400;
        if !ok {
            bad.push(format!(
                "{idx} {p}: {left:?} {} {} {}",
                sixth.status, pricey.status, badcost.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16203 CAP-16228 CAP-16253 CAP-16328 CAP-16353 CAP-16278 CAP-16303 CAP-16378 CAP-16403 CAP-16428 CAP-16453 CAP-16478: W3C trace propagation and span export on every existing grid endpoint: an incoming `traceparent` is answered with the same trace id and a new span id, the span (method, path, status, parent) appears in the OTLP-shaped export `GET /v1/nexus/layer/spans` and in the Prometheus text `GET /v1/nexus/layer/metrics`, `x-nexus-trace: 1` starts a trace, and a malformed traceparent is refused (400).
#[tokio::test]
async fn xiv_proxy_layer_trace_every_endpoint() {
    let (base, _dir) = server("trace").await;
    let mut bad = Vec::new();
    let mut want: Vec<(String, String, String)> = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let trace = format!("{:032x}", 0xabc000u128 + *idx as u128);
        let parent = format!("{:016x}", 0x1000u64 + *idx as u64);
        let tp = format!("00-{trace}-{parent}-01");
        let a = call(&base, m, p, &body, &[("traceparent", &tp)], "", true).await;
        let out = h(&a, "traceparent").unwrap_or("").to_string();
        let parts: Vec<&str> = out.split('-').collect();
        let fresh = call(&base, m, p, &body, &[("x-nexus-trace", "1")], "", true).await;
        let malformed = call(
            &base,
            m,
            p,
            &body,
            &[("traceparent", "00-ABC-def-01")],
            "",
            true,
        )
        .await;
        let ok = parts.len() == 4
            && parts[1] == trace
            && parts[2] != parent
            && parts[2].len() == 16
            && h(&fresh, "traceparent").map_or(false, |v| {
                v.split('-')
                    .nth(1)
                    .map_or(false, |t| t.len() == 32 && t != trace)
            })
            && malformed.status == 400;
        if !ok {
            bad.push(format!("{idx} {p}: {out}"));
            continue;
        }
        want.push((
            p.replace("{id}", "probe1").replace("{job_id}", "probe1"),
            trace,
            format!("{} {}", a.status, parent),
        ));
    }
    let spans: serde_json::Value = serde_json::from_slice(
        &call(&base, "GET", "/v1/nexus/layer/spans", b"", &[], "", true)
            .await
            .body,
    )
    .unwrap();
    let list = spans["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap()
        .clone();
    let metrics = String::from_utf8(
        call(&base, "GET", "/v1/nexus/layer/metrics", b"", &[], "", true)
            .await
            .body,
    )
    .unwrap();
    for (path, trace, st_parent) in &want {
        let parent = st_parent.split(' ').nth(1).unwrap();
        let found = list.iter().any(|s| {
            s["traceId"] == trace.as_str()
                && s["parentSpanId"] == parent
                && s["name"]
                    .as_str()
                    .map_or(false, |n| n.ends_with(path.as_str()))
        });
        if !found || !metrics.contains(&format!("path=\"{path}\"")) {
            bad.push(format!("{path}: span or metric missing"));
        }
    }
    let unauth = call(&base, "GET", "/v1/nexus/layer/spans", b"", &[], "", false).await;
    assert_eq!(unauth.status, 401);
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16194 CAP-16219 CAP-16244 CAP-16319 CAP-16344 CAP-16269 CAP-16294 CAP-16369 CAP-16394 CAP-16419 CAP-16444 CAP-16469 CAP-1839: Multi-tenant `(tenant_id, workspace_id)` isolation on every existing grid endpoint: the same idempotency key under tenant A replays A's answer (handler not re-run) but is a fresh call for tenant B and for the same tenant's other workspace, the three namespaces differ, budgets of two tenants with the same budget name are independent (A exhausted, B still admitted), and a malformed tenant or workspace id is refused (400).
#[tokio::test]
async fn xiv_proxy_layer_tenant_isolation_every_endpoint() {
    let (base, _dir) = server("tenant").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let key = format!("t-{idx}");
        let a = |ws: &'static str, tenant: &'static str| {
            let mut v = vec![
                ("idempotency-key", key.clone()),
                ("x-nexus-tenant", tenant.to_string()),
            ];
            if !ws.is_empty() {
                v.push(("x-nexus-workspace", ws.to_string()));
            }
            v
        };
        let go = |hs: Vec<(&'static str, String)>| {
            let base = base.clone();
            let body = body.clone();
            async move {
                let refs: Vec<(&str, &str)> = hs.iter().map(|(k, v)| (*k, v.as_str())).collect();
                call(&base, m, p, &body, &refs, "", true).await
            }
        };
        let r0 = runs(&base).await;
        let a1 = go(a("w1", "tenantA")).await;
        let a2 = go(a("w1", "tenantA")).await;
        let r1 = runs(&base).await;
        let b1 = go(a("w1", "tenantB")).await;
        let a_other_ws = go(a("w2", "tenantA")).await;
        let r2 = runs(&base).await;
        let ns = |r: &Reply| h(r, "x-nexus-namespace").unwrap_or("").to_string();
        let distinct = ns(&a1) != ns(&b1)
            && ns(&a1) != ns(&a_other_ws)
            && ns(&a1) == ns(&a2)
            && !ns(&a1).is_empty();
        let mut ok = h(&a2, "x-nexus-idempotent-replay") == Some("true")
            && h(&b1, "x-nexus-idempotent-replay").is_none()
            && h(&a_other_ws, "x-nexus-idempotent-replay").is_none()
            && r1 - r0 == 1
            && r2 - r1 == 2
            && distinct;
        // Budgets: same name, two tenants.
        let bname = format!("shared{idx}");
        for _ in 0..5 {
            call(
                &base,
                m,
                p,
                &body,
                &[("x-nexus-tenant", "tenantA"), ("x-nexus-budget", &bname)],
                "",
                true,
            )
            .await;
        }
        let a_over = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-tenant", "tenantA"), ("x-nexus-budget", &bname)],
            "",
            true,
        )
        .await;
        let b_ok = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-tenant", "tenantB"), ("x-nexus-budget", &bname)],
            "",
            true,
        )
        .await;
        ok &= a_over.status == 429
            && b_ok.status != 429
            && h(&b_ok, "x-nexus-budget-remaining") == Some("4");
        let bad_t = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-tenant", "no spaces allowed")],
            "",
            true,
        )
        .await;
        let bad_w = call(
            &base,
            m,
            p,
            &body,
            &[
                ("x-nexus-tenant", "tenantA"),
                ("x-nexus-workspace", "bad/ws"),
            ],
            "",
            true,
        )
        .await;
        ok &= bad_t.status == 400 && bad_w.status == 400;
        if !ok {
            bad.push(format!("{idx} {p}"));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// Which endpoints have a deterministic error trigger for the envelope test: every POST (an invalid JSON body) and the GET
/// routes that answer an error to a plain authenticated call with a bogus id.
async fn envelope_trigger(base: &str, m: &str, p: &str) -> Reply {
    if m == "POST" {
        call(
            base,
            m,
            p,
            b"{\"x\": SECRET-MARKER-9f3 not json",
            &[("x-nexus-error-envelope", "1")],
            "",
            true,
        )
        .await
    } else {
        call(
            base,
            m,
            p,
            b"",
            &[("x-nexus-error-envelope", "1")],
            "?carve_id=SECRET-MARKER-9f3",
            true,
        )
        .await
    }
}

/// CAP-16200 CAP-16225 CAP-16250 CAP-16275 CAP-16300 CAP-16350 CAP-16400 CAP-16425 CAP-16450 CAP-16475: Fail-closed sanitised error envelope (opt-in `x-nexus-error-envelope: 1`) on the nexus-proxy grid routes that have a deterministic error trigger: the answer keeps its status but its body becomes one fixed envelope, a marker planted in the bad input never appears, and without the header nothing is rewritten.
#[tokio::test]
async fn xiv_proxy_layer_error_envelope_every_endpoint() {
    let (base, _dir) = server("envelope").await;
    let mut bad = Vec::new();
    let mut checked = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let plain = if *m == "POST" {
            call(
                &base,
                m,
                p,
                b"{\"x\": SECRET-MARKER-9f3 not json",
                &[],
                "",
                true,
            )
            .await
        } else {
            call(&base, m, p, b"", &[], "?carve_id=SECRET-MARKER-9f3", true).await
        };
        if plain.status < 400 {
            continue; // no error to wrap on this route with this trigger
        }
        let a = envelope_trigger(&base, m, p).await;
        let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap_or_default();
        let text = String::from_utf8_lossy(&a.body);
        let ok = a.status == plain.status
            && h(&a, "x-nexus-error-envelope") == Some("sanitized")
            && h(&a, "content-type").map_or(false, |c| c.starts_with("application/json"))
            && v["error"]["status"] == a.status
            && v["error"]["request_id"]
                .as_str()
                .map_or(false, |s| s.len() == 16)
            && v["error"]["message"]
                .as_str()
                .map_or(false, |s| s.len() < 80)
            && v["error"].as_object().map_or(false, |o| o.len() == 4)
            && !text.contains("SECRET-MARKER")
            && !text.contains("expected")
            && !text.contains("line ")
            && !text.contains("src/");
        // Without the header nothing is rewritten.
        if h(&plain, "x-nexus-error-envelope").is_some() {
            bad.push(format!("{idx} {p}: envelope without opt-in"));
        }
        if !ok {
            bad.push(format!("{idx} {p}: {} {text}", a.status));
        }
        checked.push(*idx);
    }
    // The ticked ids below cover exactly the routes that were checked here.
    assert!(bad.is_empty(), "{bad:?}");
    let mut sorted = checked.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        [53, 54, 55, 56, 57, 59, 61, 62, 63, 64],
        "the doc line ids must match the checked routes exactly"
    );
}

/// CAP-16187 CAP-16212 CAP-16237 CAP-16262 CAP-16287 CAP-16312 CAP-16337 CAP-16362 CAP-16387 CAP-16412 CAP-16437 CAP-16462: Mutual-Ed25519 request authentication (opt-in headers `x-nexus-client-key` / `-sig` / `-ts`) on every existing grid
/// endpoint: a request signed by a trusted client key over method, path, time and body hash passes to the real handler, and a tampered
/// body or path, a stale timestamp, a replayed signature, an untrusted key, a missing key and malformed hex are each refused with 401
/// before the handler runs (the handler counter does not move); with a receipt request the answer is signed in return (mutual).
#[tokio::test]
async fn xiv_proxy_layer_mutual_ed25519_every_endpoint() {
    let (base, _dir) = server("mutual").await;
    let kp = client_key(7);
    let other = client_key(9);
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let seen = p.replace("{id}", "probe1").replace("{job_id}", "probe1");
        let mk = |k: &ring::signature::Ed25519KeyPair,
                  path: &str,
                  b: &[u8],
                  ts: i64|
         -> Vec<(String, String)> { client_headers(k, m, path, b, ts) };
        let call_with = |hs: Vec<(String, String)>, b: Vec<u8>| {
            let base = base.clone();
            let (m, p) = (m.to_string(), p.to_string());
            async move {
                let hs2: Vec<(&str, &str)> =
                    hs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
                call(&base, &m, &p, &b, &hs2, "", true).await
            }
        };
        let before = runs(&base).await;
        let good_h = mk(&kp, &seen, &body, now_ms());
        let a = call_with(good_h.clone(), body.clone()).await;
        let after_good = runs(&base).await;
        let replay = call_with(good_h.clone(), body.clone()).await;
        let stale = call_with(
            mk(&kp, &seen, &body, now_ms() - 10 * 60 * 1000),
            body.clone(),
        )
        .await;
        let wrong_path = call_with(mk(&kp, "/v1/nexus/other", &body, now_ms()), body.clone()).await;
        let tampered = call_with(mk(&kp, &seen, b"{\"tampered\":1}", now_ms()), body.clone()).await;
        let untrusted = call_with(mk(&other, &seen, &body, now_ms()), body.clone()).await;
        let mut nokey = mk(&kp, &seen, &body, now_ms());
        nokey.remove(0);
        let missing = call_with(nokey, body.clone()).await;
        let malformed = call_with(
            vec![
                ("x-nexus-client-key".into(), "zz".into()),
                ("x-nexus-client-sig".into(), "zz".into()),
                ("x-nexus-client-ts".into(), now_ms().to_string()),
            ],
            body.clone(),
        )
        .await;
        let after_bad = runs(&base).await;
        let code = |r: &Reply| String::from_utf8_lossy(&r.body).to_string();
        let ok = !code(&a).contains("client_")
            && after_good - before == 1
            && replay.status == 401
            && code(&replay).contains("client_sig_replayed")
            && stale.status == 401
            && code(&stale).contains("client_sig_stale")
            && wrong_path.status == 401
            && code(&wrong_path).contains("client_sig_invalid")
            && (*m == "GET"
                || (tampered.status == 401 && code(&tampered).contains("client_sig_invalid")))
            && untrusted.status == 401
            && code(&untrusted).contains("client_key_untrusted")
            && missing.status == 401
            && code(&missing).contains("client_key_missing")
            && malformed.status == 401
            && code(&malformed).contains("client_sig_invalid")
            && after_bad == after_good;
        if !ok {
            bad.push(format!(
                "{idx} {p}: {} {} {} {} {}",
                a.status, replay.status, stale.status, wrong_path.status, tampered.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16209 CAP-16234 CAP-16259 CAP-16284 CAP-16309 CAP-16334 CAP-16359 CAP-16384 CAP-16409 CAP-16434 CAP-16459 CAP-16484: Audit-log hash-chain recording in NexusStore on every proxy-served grid endpoint: with `x-nexus-audit: 1` the call is appended to a
/// MAC-chained table inside the proxy's NexusStore database and the answer carries `x-nexus-audit-seq` / `x-nexus-audit-mac`; the sequence grows by
/// one per audited call, an unaudited call writes nothing, `GET /v1/nexus/layer/audit/verify` re-verifies the chain, and an edited row is reported broken.
#[tokio::test]
async fn xiv_proxy_layer_audit_chain_every_endpoint() {
    let dbp = std::env::temp_dir().join(format!("nexus_xiv_proxy_audit_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&dbp);
    std::env::set_var("NEXUS_XIV_AUDIT_DB", &dbp);
    std::env::set_var("NEXUS_XIV_AUDIT_KEY", hex::encode([0x5au8; 32]));
    let (base, _) = server("audit").await;
    let mut bad = Vec::new();
    let mut expect = 0u64;
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let a = call(&base, m, p, &body, &[("x-nexus-audit", "1")], "", true).await;
        expect += 1;
        let seq = h(&a, "x-nexus-audit-seq").and_then(|v| v.parse::<u64>().ok());
        let mac = h(&a, "x-nexus-audit-mac").unwrap_or("");
        let plain = call(&base, m, p, &body, &[("x-nexus-trace", "1")], "", true).await;
        if !(seq == Some(expect) && mac.len() == 64 && h(&plain, "x-nexus-audit-seq").is_none()) {
            bad.push(format!("{idx} {p}: seq {seq:?} status {}", a.status));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    let v = call(
        &base,
        "GET",
        "/v1/nexus/layer/audit/verify",
        b"",
        &[],
        "",
        true,
    )
    .await;
    let v: serde_json::Value = serde_json::from_slice(&v.body).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["rows"].as_u64(), Some(expect));
    let conn = rusqlite::Connection::open(&dbp).unwrap();
    conn.execute(
        "UPDATE nx_audit_chain SET path = '/forged' WHERE seq = 2",
        [],
    )
    .unwrap();
    let v = call(
        &base,
        "GET",
        "/v1/nexus/layer/audit/verify",
        b"",
        &[],
        "",
        true,
    )
    .await;
    let v: serde_json::Value = serde_json::from_slice(&v.body).unwrap();
    assert_eq!(v["ok"], false);
    assert!(
        v["broken"].as_array().unwrap().iter().any(|x| x == 2),
        "{v}"
    );
}

/// Writes the test hook modules once and returns the `NEXUS_XIV_HOOKS` value naming them.
fn hook_files() -> String {
    let dir = std::env::temp_dir().join(format!("nexus_fmv_proxyhooks_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mods = [
        (
            "allow",
            r#"(module (memory (export "memory") 2) (func (export "pre") (param i32) (result i32) i32.const 0) (func (export "post") (param i32 i32) (result i32) i32.const 0))"#,
        ),
        (
            "bang",
            r#"(module (memory (export "memory") 2)
          (func (export "pre") (param $len i32) (result i32) (local $i i32)
            (block $out (loop $l
              (br_if $out (i32.ge_u (local.get $i) (local.get $len)))
              (if (i32.eq (i32.load8_u (local.get $i)) (i32.const 33)) (then (return (i32.const 7))))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $l)))
            i32.const 0))"#,
        ),
        (
            "echo_status",
            r#"(module (memory (export "memory") 2) (func (export "post") (param i32 i32) (result i32) local.get 0))"#,
        ),
        (
            "spin",
            r#"(module (memory (export "memory") 2) (func (export "pre") (param i32) (result i32) (loop $l (br $l)) i32.const 0))"#,
        ),
    ];
    let mut out = Vec::new();
    for (name, w) in mods {
        let f = dir.join(format!("{name}.wasm"));
        if !f.exists() {
            let tmp = dir.join(format!("{name}.{}.tmp", std::process::id()));
            std::fs::write(&tmp, wat::parse_str(w).unwrap()).unwrap();
            let _ = std::fs::rename(&tmp, &f);
        }
        out.push(format!("{name}={}", f.display()));
    }
    out.join(",")
}

/// CAP-16205 CAP-16230 CAP-16255 CAP-16280 CAP-16305 CAP-16330 CAP-16355 CAP-16380 CAP-16405 CAP-16430 CAP-16455 CAP-16480: Merkle ETag and differential page answer on every proxy-served grid endpoint: `x-nexus-delta: 1` gives `etag: "nxm1-<root>"`
/// with the independently recomputed Merkle root of the 4 KiB page hashes, `if-none-match` equal to the root gives 304 only when unchanged,
/// `x-nexus-delta-base` of a remembered answer gives only the changed pages (rebuilding reproduces the new root), an unknown base falls back to
/// the full body and malformed delta headers are refused with 400.
#[tokio::test]
async fn xiv_proxy_layer_merkle_etag_every_endpoint() {
    fn ref_root(body: &[u8]) -> String {
        let mut level: Vec<Vec<u8>> = if body.is_empty() {
            vec![Sha256::digest([0u8]).to_vec()]
        } else {
            body.chunks(4096)
                .map(|c| {
                    let mut h = Sha256::new();
                    h.update([0u8]);
                    h.update(c);
                    h.finalize().to_vec()
                })
                .collect()
        };
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|p| {
                    if p.len() == 2 {
                        let mut h = Sha256::new();
                        h.update([1u8]);
                        h.update(&p[0]);
                        h.update(&p[1]);
                        h.finalize().to_vec()
                    } else {
                        p[0].clone()
                    }
                })
                .collect();
        }
        hex::encode(&level[0])
    }
    let (base, _dir) = server("merkle").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let a = call(&base, m, p, &body, &[("x-nexus-delta", "1")], "", true).await;
        let root_a = h(&a, "x-nexus-merkle-root").unwrap_or("").to_string();
        let mut ok = a.status < 500
            && root_a == ref_root(&a.body)
            && h(&a, "etag") == Some(format!("\"nxm1-{root_a}\"").as_str());
        let inm = format!("\"nxm1-{root_a}\"");
        let b = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-delta", "1"), ("if-none-match", &inm)],
            "",
            true,
        )
        .await;
        let root_b = h(&b, "x-nexus-merkle-root").unwrap_or("").to_string();
        ok &= if b.status == 304 {
            b.body.is_empty() && root_b == root_a && a.status < 300
        } else {
            root_b != root_a || a.status >= 300
        };
        let d = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-delta", "1"), ("x-nexus-delta-base", &root_a)],
            "",
            true,
        )
        .await;
        let root_d = h(&d, "x-nexus-merkle-root").unwrap_or("").to_string();
        if h(&d, "content-type") == Some("application/vnd.nexus.delta+json") {
            let v: serde_json::Value = serde_json::from_slice(&d.body).unwrap_or_default();
            let total = v["total_len"].as_u64().unwrap_or(0) as usize;
            let mut rebuilt = a.body.clone();
            rebuilt.resize(total.div_ceil(4096) * 4096, 0);
            for c in v["changed"].as_array().cloned().unwrap_or_default() {
                let i = c["index"].as_u64().unwrap_or(0) as usize;
                let data = hex::decode(c["data_hex"].as_str().unwrap_or("")).unwrap_or_default();
                rebuilt[i * 4096..i * 4096 + data.len()].copy_from_slice(&data);
            }
            rebuilt.truncate(total);
            ok &= ref_root(&rebuilt) == root_d && v["base"] == root_a.as_str();
        } else {
            ok &= root_d == ref_root(&d.body) && a.status >= 300;
        }
        let u = call(
            &base,
            m,
            p,
            &body,
            &[
                ("x-nexus-delta", "1"),
                ("x-nexus-delta-base", &"a".repeat(64)),
            ],
            "",
            true,
        )
        .await;
        ok &= h(&u, "x-nexus-delta") == Some("full-base-unknown");
        let e1 = call(&base, m, p, &body, &[("x-nexus-delta", "2")], "", true).await;
        let e2 = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-delta-base", &"a".repeat(64))],
            "",
            true,
        )
        .await;
        ok &= e1.status == 400 && e2.status == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: a={} b={} d={}",
                a.status, b.status, d.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16207 CAP-16232 CAP-16257 CAP-16282 CAP-16307 CAP-16332 CAP-16357 CAP-16382 CAP-16407 CAP-16432 CAP-16457 CAP-16482: WASI-style plugin pre-hook and post-hook policy extension point on every proxy-served grid endpoint: hooks installed from
/// `NEXUS_XIV_HOOKS` (import-free WebAssembly, fuel, 1 MiB memory) run before the handler and on the answer; a pre-hook deny is 403 with the
/// handler not run, a post-hook sees the real status and its deny replaces the answer, a runaway hook is stopped by fuel and refused, and unknown
/// hook names are 400.
#[tokio::test]
async fn xiv_proxy_layer_policy_hooks_every_endpoint() {
    let (base, _dir) = server("hooks").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let plain = call(&base, m, p, &body, &[], "", true).await;
        let allow = call(&base, m, p, &body, &[("x-nexus-hook", "allow")], "", true).await;
        let mut ok = allow.status == plain.status && h(&allow, "x-nexus-hook-micros").is_some();
        if *m == "POST" {
            let before = runs(&base).await;
            let d = call(
                &base,
                m,
                p,
                br#"{"x":"!"}"#,
                &[("x-nexus-hook", "bang")],
                "",
                true,
            )
            .await;
            ok &= d.status == 403
                && h(&d, "x-nexus-hook-verdict") == Some("7")
                && runs(&base).await == before;
        }
        let e = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-hook", "echo_status")],
            "",
            true,
        )
        .await;
        ok &= e.status == 403
            && String::from_utf8_lossy(&e.body).contains("hook_denied_post")
            && h(&e, "x-nexus-hook-verdict") == Some(plain.status.to_string().as_str());
        let before = runs(&base).await;
        let s = call(&base, m, p, &body, &[("x-nexus-hook", "spin")], "", true).await;
        ok &= s.status == 403
            && h(&s, "x-nexus-hook-verdict") == Some("hook_ran_out_of_fuel")
            && runs(&base).await == before;
        let u = call(&base, m, p, &body, &[("x-nexus-hook", "nope")], "", true).await;
        ok &= u.status == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: plain={} allow={} echo={} {:?} spin={}",
                plain.status,
                allow.status,
                e.status,
                h(&e, "x-nexus-hook-verdict"),
                s.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16195 CAP-16220 CAP-16245 CAP-16270 CAP-16295 CAP-16320 CAP-16345 CAP-16370 CAP-16395 CAP-16420 CAP-16445 CAP-16470: Pre-egress airlock secret, token and PII scrubbing filter on every proxy-served grid endpoint: with `x-nexus-scrub: 1` the real
/// answer passes the mesh airlock scrubber before it is signed, cached or sent; planted credentials in the request never appear in the scrubbed
/// answer, every scrubbed text answer is clean under the scrubber's residue detectors, counts are reported in `x-nexus-scrub`, a non-text answer
/// is refused with 502 (fail closed) and a malformed header with 400.
#[tokio::test]
async fn xiv_proxy_layer_scrub_every_endpoint() {
    use nexus_mesh::scrubber::{is_clean, Policy};
    let (base, _dir) = server("scrub").await;
    let policy = Policy {
        strip_code_literals: false,
        ..Default::default()
    };
    let fakes = [
        format!("AKIA{}", "QWERTYUIOPASDFGH"),
        format!("{}@{}", "someone.private", "example.org"),
    ];
    let planted = serde_json::json!({"text": format!("{} {}", fakes[0], fakes[1]), "query": fakes[1], "name": fakes[0]}).to_string();
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = if *m == "POST" {
            planted.clone().into_bytes()
        } else {
            Vec::new()
        };
        let plain = call(&base, m, p, &body, &[], "", true).await;
        let s = call(&base, m, p, &body, &[("x-nexus-scrub", "1")], "", true).await;
        let text = String::from_utf8_lossy(&s.body).to_string();
        let mut ok = !fakes.iter().any(|f| text.contains(f.as_str()));
        if std::str::from_utf8(&plain.body).is_ok() {
            ok &= s.status == plain.status
                && h(&s, "x-nexus-scrub").is_some()
                && is_clean(&text, &policy);
        } else {
            ok &= s.status == 502;
        }
        ok &= call(&base, m, p, &body, &[("x-nexus-scrub", "2")], "", true)
            .await
            .status
            == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: plain={} scrub={} {:?}",
                plain.status,
                s.status,
                h(&s, "x-nexus-scrub")
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16206 CAP-16231 CAP-16256 CAP-16281 CAP-16306 CAP-16331 CAP-16356 CAP-16381 CAP-16406 CAP-16431 CAP-16456 CAP-16481: Asynchronous webhook and reactive sentinel event trigger on every proxy-served grid endpoint: with `x-nexus-webhook: <sink>` (sink
/// registered from `NEXUS_XIV_WEBHOOKS`) the completed call is POSTed in the background to the sink with an Ed25519 signature that verifies against the
/// server's receipt key, carries the real status and the SHA-256 of the exact answer, is listed in `GET /v1/nexus/layer/events`, and unknown sink names
/// are refused with 400 before the handler runs.
#[tokio::test]
async fn xiv_proxy_layer_webhook_every_endpoint() {
    type Inbox = std::sync::Arc<std::sync::Mutex<Vec<(String, String, String, Vec<u8>)>>>;
    let inbox: Inbox = Default::default();
    let ib = inbox.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let ib = ib.clone();
                async move {
                    let g = |k: &str| {
                        headers
                            .get(k)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string()
                    };
                    ib.lock().unwrap().push((
                        g("x-nexus-event-id"),
                        g("x-nexus-event-sig"),
                        g("x-nexus-event-key"),
                        body.to_vec(),
                    ));
                    axum::http::StatusCode::NO_CONTENT
                }
            },
        ),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    // Unique sink name per process: other tests in this binary may build routers with the same env var at the same time.
    let name = format!("ops{}", std::process::id());
    std::env::set_var("NEXUS_XIV_WEBHOOKS", format!("{name}={url}"));
    let (base, _dir) = server("webhook").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let a = call(&base, m, p, &body, &[("x-nexus-webhook", &name)], "", true).await;
        let id = h(&a, "x-nexus-event-id").unwrap_or("").to_string();
        let mut got = None;
        for _ in 0..100 {
            if let Some(e) = inbox.lock().unwrap().iter().find(|e| e.0 == id).cloned() {
                got = Some(e);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let ok = match got {
            Some((_, sig, key, ev_body)) => {
                let v = UnparsedPublicKey::new(&ED25519, &hex::decode(&key).unwrap_or_default())
                    .verify(
                        &ev_body,
                        &hex::decode(sig.trim_start_matches("nxe1.")).unwrap_or_default(),
                    )
                    .is_ok();
                let ev: serde_json::Value = serde_json::from_slice(&ev_body).unwrap_or_default();
                v && ev["status"].as_u64() == Some(a.status as u64)
                    && ev["response_sha256"] == hex::encode(Sha256::digest(&a.body)).as_str()
            }
            None => false,
        };
        let before = runs(&base).await;
        let u = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-webhook", "nobody")],
            "",
            true,
        )
        .await;
        let ok = ok && u.status == 400 && runs(&base).await == before;
        if !ok {
            bad.push(format!("{idx} {m} {p}: status {} id {id}", a.status));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    let log: serde_json::Value = serde_json::from_slice(
        &call(&base, "GET", "/v1/nexus/layer/events", b"", &[], "", true)
            .await
            .body,
    )
    .unwrap();
    assert!(log["events"].as_array().unwrap().len() >= ENDPOINTS.len());
}

/// CAP-1799: Deterministic pre-execution verifier gate (opt-in `x-nexus-verify: 1`) on every proxy-served grid endpoint: a well-formed request passes to the
/// real handler and the answer carries `x-nexus-verified: 1`; a GET with a body, a non-JSON body and a 40-level-deep body are refused with 422 and a
/// stable `verifier_*` code before the handler runs (the handler counter does not move); a malformed header value is refused with 400.
#[tokio::test]
async fn xiv_proxy_layer_verifier_gate_every_endpoint() {
    let (base, _x) = server("verify").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let before = runs(&base).await;
        let ok = call(&base, m, p, &body, &[("x-nexus-verify", "1")], "", true).await;
        let after_ok = runs(&base).await;
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        let (refuse_body, expect_code, deep_body): (Vec<u8>, &str, Vec<u8>) = if *m == "GET" {
            (b"{}".to_vec(), "verifier_get_body", Vec::new())
        } else {
            (b"[1,2".to_vec(), "verifier_not_json", deep.into_bytes())
        };
        let c = reqwest::Client::new();
        let raw = |b: Vec<u8>| {
            let u = url(&base, p);
            let c = c.clone();
            let m = m.to_string();
            async move {
                let r = if m == "POST" {
                    c.post(u).header("content-type", "application/json")
                } else {
                    c.get(u)
                };
                let r = r
                    .bearer_auth(TOKEN)
                    .header("x-nexus-verify", "1")
                    .body(b)
                    .send()
                    .await
                    .unwrap();
                (
                    r.status().as_u16(),
                    String::from_utf8_lossy(&r.bytes().await.unwrap()).to_string(),
                )
            }
        };
        let (s1, b1) = raw(refuse_body).await;
        let deep_ok = if *m == "POST" {
            let (s2, b2) = raw(deep_body).await;
            s2 == 422 && b2.contains("verifier_too_deep")
        } else {
            true
        };
        let after_bad = runs(&base).await;
        let hdr_bad = call(&base, m, p, &body, &[("x-nexus-verify", "2")], "", true).await;
        let good = h(&ok, "x-nexus-verified") == Some("1") && after_ok - before == 1;
        if !(good
            && s1 == 422
            && b1.contains(expect_code)
            && deep_ok
            && after_bad == after_ok
            && hdr_bad.status == 400)
        {
            bad.push(format!(
                "{idx} {p}: ok {} verified {:?} refuse {s1} {b1}",
                ok.status,
                h(&ok, "x-nexus-verified")
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-1791: Zero-copy binary frame encoding (opt-in `x-nexus-bin: 1`) on every proxy-served grid endpoint: the answer is a 64-byte descriptor (magic `NXB1`, version, HTTP
/// status, body length, SHA-256 of the body, content-type code) followed by the unchanged body and zero padding to a multiple of 64 bytes; the body inside the frame equals
/// the plain JSON answer byte for byte (checked through an idempotent replay), the descriptor hash matches it, and a malformed header value is refused with 400.
#[tokio::test]
async fn xiv_proxy_layer_binary_frame_every_endpoint() {
    let (base, _x) = server("bin").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let key = format!("bin-{idx}");
        let a = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-bin", "1"), ("idempotency-key", &key)],
            "",
            true,
        )
        .await;
        let plain = call(&base, m, p, &body, &[("idempotency-key", &key)], "", true).await;
        let f = &a.body;
        let len = if f.len() >= 16 {
            u64::from_be_bytes(f[8..16].try_into().unwrap()) as usize
        } else {
            usize::MAX
        };
        let ok = f.len() >= 64
            && f.len() % 64 == 0
            && &f[0..4] == b"NXB1"
            && f[4] == 1
            && u16::from_be_bytes([f[6], f[7]]) == plain.status
            && a.status == plain.status
            && len <= f.len() - 64
            && f.len() - 64 - len < 64
            && f[64..64 + len] == plain.body[..]
            && f[16..48] == Sha256::digest(&plain.body)[..]
            && f[64 + len..].iter().all(|b| *b == 0)
            && f[49..64].iter().all(|b| *b == 0)
            && h(&a, "content-type") == Some("application/x-nexus-bin")
            && h(&a, "x-nexus-bin") == Some("NXB1");
        let hdr_bad = call(&base, m, p, &body, &[("x-nexus-bin", "yes")], "", true).await;
        if !(ok && hdr_bad.status == 400) {
            bad.push(format!(
                "{idx} {p}: status {} frame {} bytes",
                a.status,
                f.len()
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16197 CAP-16222 CAP-16247 CAP-16272 CAP-16297 CAP-16322 CAP-16347 CAP-16372 CAP-16397 CAP-16422 CAP-16447 CAP-16472: Bitemporal `as_of_utc` point-in-time historical query support on every proxy-served grid endpoint: answers recorded with
/// `x-nexus-history: 1` carry their transaction time; `?as_of_utc=` / `x-nexus-as-of` returns exactly the answer current at that instant without
/// running the handler, picks the right version among two, answers 404 before the first record and for another tenant, and 400 for a bad timestamp.
#[tokio::test]
async fn xiv_proxy_layer_as_of_every_endpoint() {
    let (base, _dir) = server("asof").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let t0 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            - 5;
        let v1 = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-history", "1"), ("x-nexus-tenant", "t1")],
            "",
            true,
        )
        .await;
        let tx1: u64 = h(&v1, "x-nexus-history-tx")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        let v2 = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-history", "1"), ("x-nexus-tenant", "t1")],
            "",
            true,
        )
        .await;
        let tx2: u64 = h(&v2, "x-nexus-history-tx")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let before = runs(&base).await;
        let q1 = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-tenant", "t1")],
            &format!("?as_of_utc={tx1}"),
            true,
        )
        .await;
        let q2 = call(
            &base,
            m,
            p,
            &body,
            &[
                ("x-nexus-tenant", "t1"),
                ("x-nexus-as-of", &tx2.to_string()),
            ],
            "",
            true,
        )
        .await;
        let early = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-tenant", "t1")],
            &format!("?as_of_utc={t0}"),
            true,
        )
        .await;
        let other = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-tenant", "t2")],
            &format!("?as_of_utc={tx2}"),
            true,
        )
        .await;
        let malformed = call(
            &base,
            m,
            p,
            &body,
            &[],
            "?as_of_utc=2026-99-99T00:00:00Z",
            true,
        )
        .await;
        let ok = tx2 > tx1
            && tx1 > 0
            && q1.body == v1.body
            && q1.status == v1.status
            && q2.body == v2.body
            && h(&q2, "x-nexus-as-of-tx") == Some(tx2.to_string().as_str())
            && early.status == 404
            && other.status == 404
            && malformed.status == 400
            && runs(&base).await == before;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: {tx1}/{tx2} {} {} {} {} {}",
                q1.status, q2.status, early.status, other.status, malformed.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-1831: Real-time desktop UI and CLI telemetry stream on every proxy-served grid endpoint: with `x-nexus-telemetry: 1` each call publishes one structured
/// `progress` event (topic `api.<group>`, id = the call's span id, value = handler latency in ms, done) to the live bus the desktop Live panel and
/// `telemetry tail` read; the answer names the event (`x-nexus-telemetry-id` / `-topic`) and `GET /v1/nexus/db/telemetry/recent?topics=<topic>` returns it; a malformed header is 400.
#[tokio::test]
async fn xiv_proxy_layer_telemetry_stream_every_endpoint() {
    let (base, _x) = server("telemetry").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let a = call(&base, m, p, &body, &[("x-nexus-telemetry", "1")], "", true).await;
        let (Some(id), Some(topic)) = (
            h(&a, "x-nexus-telemetry-id").map(str::to_string),
            h(&a, "x-nexus-telemetry-topic").map(str::to_string),
        ) else {
            bad.push(format!(
                "{idx} {p}: no telemetry headers (status {})",
                a.status
            ));
            continue;
        };
        let want_topic = format!(
            "api.{}",
            p.trim_start_matches("/v1/nexus/")
                .split('/')
                .next()
                .unwrap()
        );
        let r = call(
            &base,
            "GET",
            "/v1/nexus/db/telemetry/recent",
            b"",
            &[],
            &format!("?topics={topic}"),
            true,
        )
        .await;
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
        let found = v["events"].as_array().map_or(false, |es| {
            es.iter().any(|e| {
                e["id"] == id.as_str()
                    && e["topic"] == topic.as_str()
                    && e["kind"] == "progress"
                    && e["done"] == true
                    && e["value"].as_f64().map_or(false, |x| x >= 0.0)
            })
        });
        let hdr_bad = call(&base, m, p, &body, &[("x-nexus-telemetry", "on")], "", true).await;
        if !(found && topic == want_topic && hdr_bad.status == 400) {
            bad.push(format!(
                "{idx} {p}: found {found} topic {topic} recent {} {}",
                r.status,
                String::from_utf8_lossy(&r.body)
                    .chars()
                    .take(200)
                    .collect::<String>()
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// Sends a POST whose body never finishes arriving (declared 4096 bytes, 2 sent) so the call stays in flight; returns the raw answer text.
async fn slow_post(base: &str, path: &str, extra: &[(&str, &str)]) -> tokio::task::JoinHandle<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = base.trim_start_matches("http://").to_string();
    let path = path.replace("{id}", "probe1").replace("{job_id}", "probe1");
    let mut head = format!("POST {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {TOKEN}\r\ncontent-type: application/json\r\ncontent-length: 4096\r\nconnection: close\r\n");
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n{\"");
    tokio::spawn(async move {
        let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
        c.write_all(head.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), c.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).to_string()
    })
}

/// CAP-16210 CAP-16235 CAP-16260 CAP-16285 CAP-16310 CAP-16335 CAP-16410 CAP-16435 CAP-16460 CAP-16485: Instant cancellation and preemptive QoS yield on every proxy-served POST grid endpoint: a `x-nexus-priority: background` call still
/// in flight is dropped when an interactive call of the same tenant arrives (`503 preempted`, `retry-after`, median signal-to-answer under 2 ms, each
/// under 20 ms), another tenant does not preempt it, the background handler never runs, `POST /v1/nexus/layer/cancel` cancels a named call with
/// `409 cancelled`, and malformed priority values are 400.
#[test]
fn xiv_proxy_layer_cancel_preempt_every_post_endpoint() {
    // A multi-threaded runtime so the server is not starved by the test client on one thread (latency is measured server-side).
    tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap().block_on(async {
        let (base, _dir) = server("cancel").await;
        let mut bad = Vec::new();
        let mut lats = Vec::new();
        let in_flight = |b: String| async move {
            // Wait until the layer has registered the call: a cancel by a fixed id reports it once it is there.
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            b
        };
        for (idx, m, p) in ENDPOINTS.iter().filter(|e| e.1 == "POST") {
            if matches!(idx, 11 | 36 | 70) {
                continue;
            }
            let before = runs(&base).await;
            // 1) Preemption by an interactive call of the same tenant (tenant t1); another tenant (t2) does not preempt.
            let bg = slow_post(&base, p, &[("x-nexus-priority", "background"), ("x-nexus-tenant", "t1"), ("x-nexus-request-id", &format!("bg-{idx}"))]).await;
            let base2 = in_flight(base.clone()).await;
            let other = call(&base2, "GET", "/v1/nexus/mesh/config", b"", &[("x-nexus-priority", "interactive"), ("x-nexus-tenant", "t2")], "", true).await;
            let still = !bg.is_finished();
            let inter = call(&base2, m, p, b"{}", &[("x-nexus-priority", "interactive"), ("x-nexus-tenant", "t1")], "", true).await;
            let ans = tokio::time::timeout(std::time::Duration::from_secs(2), bg).await.map(|r| r.unwrap()).unwrap_or_default();
            let lat: u64 = ans.lines().find_map(|l| l.strip_prefix("x-nexus-cancel-latency-us: ")).and_then(|v| v.trim().parse().ok()).unwrap_or(u64::MAX);
            lats.push(lat);
            let mut ok = still && h(&other, "x-nexus-preempted") == Some("0") && ans.starts_with("HTTP/1.1 503") && ans.contains("preempted") && ans.contains("retry-after: 1")
                && lat < 20_000 && h(&inter, "x-nexus-preempted") == Some("1");
            // 2) Cancel by id.
            let bg2 = slow_post(&base, p, &[("x-nexus-priority", "background"), ("x-nexus-request-id", &format!("c-{idx}"))]).await;
            let base3 = in_flight(base.clone()).await;
            let c = call(&base3, "POST", "/v1/nexus/layer/cancel", format!("{{\"request_id\":\"c-{idx}\"}}").as_bytes(), &[], "", true).await;
            let ans2 = tokio::time::timeout(std::time::Duration::from_secs(2), bg2).await.map(|r| r.unwrap()).unwrap_or_default();
            ok &= c.status == 200 && String::from_utf8_lossy(&c.body).contains("\"cancelled\":1") && ans2.starts_with("HTTP/1.1 409") && ans2.contains("cancelled");
            // Only the interactive call reached a handler (the GET on mesh/config and the interactive POST): background handlers never ran.
            let after = runs(&base).await;
            ok &= after - before == 2;
            ok &= call(&base, m, p, b"{}", &[("x-nexus-priority", "urgent")], "", true).await.status == 400;
            if !ok {
                bad.push(format!("{idx} {p}: still={still} other={:?} inter={:?} lat={lat} ans={} ans2={} cancel={} runs+{}", h(&other, "x-nexus-preempted"), h(&inter, "x-nexus-preempted"), ans.lines().next().unwrap_or(""), ans2.lines().next().unwrap_or(""), c.status, after - before));
            }
        }
        assert!(bad.is_empty(), "{bad:?}");
        lats.sort_unstable();
        println!("preemption latency us: median {} max {}", lats[lats.len() / 2], lats[lats.len() - 1]);
        // The <2 ms target is the median signal-to-answer time (debug build, client and server share one test process);
        // every single call must still finish within 20 ms.
        assert!(lats[lats.len() / 2] < 2000, "median {} us", lats[lats.len() / 2]);
        assert_eq!(call(&base, "POST", "/v1/nexus/layer/cancel", b"{\"request_id\":\"x\"}", &[], "", false).await.status, 401);
    });
}

/// CAP-1815: Bounded memory and worst-case latency for the proxy half of the co-processor group (`POST /v1/nexus/db/twin/index`, `/db/twin/impact`,
/// `/db/query`; `/latent/exchange` is in the runtime layer test) through the `x-nexus-sla-contract` header: each route answers with
/// `x-nexus-sla-verdict: met`, a report whose byte count matches the answer and whose RAM reading is present, and an `nxsla_` receipt that recomputes
/// from SHA-256(request), SHA-256(answer) and the exact report bytes; `max_response_bytes` smaller than the answer is refused (`503
/// sla_response_too_large`); `max_ram_mb` below the process's current memory is refused before the handler (`503 sla_ram_exceeded`, handler not run);
/// malformed contracts get `400 sla_contract_invalid`.
#[tokio::test]
async fn xiv_proxy_layer_sla_header_bounds_db_group() {
    let (base, _) = server("slahdr").await;
    let full = r#"{"max_latency_ms":60000,"max_ram_mb":1048576,"max_response_bytes":16777216,"require_proof_receipt":true}"#;
    for p in ["/v1/nexus/db/twin/index", "/v1/nexus/db/twin/impact", "/v1/nexus/db/query"] {
        let body = b"{}".to_vec();
        let a = call(&base, "POST", p, &body, &[("x-nexus-sla-contract", full)], "", true).await;
        assert_eq!(h(&a, "x-nexus-sla-verdict"), Some("met"), "{p}: {} {:?}", a.status, h(&a, "x-nexus-sla-report"));
        let rep = h(&a, "x-nexus-sla-report").unwrap().to_string();
        let v: serde_json::Value = serde_json::from_str(&rep).unwrap();
        assert_eq!(v["response_bytes"].as_u64(), Some(a.body.len() as u64), "{p}");
        assert!(v["ram_mb_after"].as_u64().is_some(), "{p}");
        let mut x = Sha256::new();
        x.update(b"NXSLA_HEADER_RECEIPT_V1:");
        x.update(Sha256::digest(&body));
        x.update(Sha256::digest(&a.body));
        x.update((rep.len() as u64).to_le_bytes());
        x.update(rep.as_bytes());
        assert_eq!(h(&a, "x-nexus-sla-receipt").unwrap(), format!("nxsla_{}", hex::encode(x.finalize())), "{p}");
        let small = call(&base, "POST", p, &body, &[("x-nexus-sla-contract", r#"{"max_response_bytes":1}"#)], "", true).await;
        assert_eq!((small.status, h(&small, "x-nexus-sla-verdict")), (503, Some("violated")), "{p}");
        assert!(String::from_utf8_lossy(&small.body).contains("sla_response_too_large"));
        let r0 = runs(&base).await;
        let ram = call(&base, "POST", p, &body, &[("x-nexus-sla-contract", r#"{"max_ram_mb":16}"#), ("x-nexus-trace", "1")], "", true).await;
        assert_eq!(ram.status, 503, "{p}");
        assert!(String::from_utf8_lossy(&ram.body).contains("sla_ram_exceeded"));
        assert_eq!(runs(&base).await, r0, "{p}: refused before the handler");
        for bad in [r#"{"bogus":1}"#, r#"{"max_response_bytes":0}"#, "{}"] {
            let b = call(&base, "POST", p, &body, &[("x-nexus-sla-contract", bad)], "", true).await;
            assert_eq!(b.status, 400, "{p} {bad}");
        }
    }
}
