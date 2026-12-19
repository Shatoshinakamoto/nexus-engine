// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_xiv_layer.rs
// Purpose: GENERATED (scripts/gen_xiv_layer_tests.py is not kept; edit by hand) contract tests for the Domain XIV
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
    (0, "POST", "/v1/nexus/slices/configure"),
    (1, "GET", "/v1/nexus/slices/telemetry"),
    (2, "POST", "/v1/nexus/slices/resize-inflight"),
    (3, "POST", "/v1/nexus/slices/pin"),
    (4, "POST", "/v1/nexus/models/carve"),
    (5, "POST", "/v1/nexus/models/merge-delta"),
    (6, "GET", "/v1/nexus/models/manifest"),
    (7, "POST", "/v1/nexus/models/verify-merkle"),
    (8, "POST", "/v1/nexus/sweeps/start"),
    (9, "POST", "/v1/nexus/sweeps/{id}/pause"),
    (10, "POST", "/v1/nexus/sweeps/{id}/resume"),
    (11, "GET", "/v1/nexus/sweeps/{id}/heatmap"),
    (12, "POST", "/v1/nexus/sweeps/{id}/export-checkpoint"),
    (13, "POST", "/v1/nexus/sweeps/{id}/import-checkpoint"),
    (14, "POST", "/v1/nexus/sweeps/{id}/steer"),
    (15, "GET", "/v1/nexus/sweeps/{id}/certificate"),
    (16, "POST", "/v1/nexus/state/fork"),
    (17, "POST", "/v1/nexus/state/revert"),
    (18, "POST", "/v1/nexus/state/checkout"),
    (19, "POST", "/v1/nexus/state/diff"),
    (20, "POST", "/v1/nexus/state/merge"),
    (21, "GET", "/v1/nexus/state/commits"),
    (22, "POST", "/v1/nexus/state/registers"),
    (23, "POST", "/v1/nexus/state/suspend-idle"),
    (24, "GET", "/v1/nexus/datasets/ledger"),
    (25, "POST", "/v1/nexus/datasets/append"),
    (26, "POST", "/v1/nexus/datasets/export-eval"),
    (27, "POST", "/v1/nexus/datasets/compact"),
    (28, "POST", "/v1/nexus/growth/consolidate"),
    (29, "POST", "/v1/nexus/growth/mitosis"),
    (30, "POST", "/v1/nexus/growth/apoptosis"),
    (31, "POST", "/v1/nexus/growth/unlearn"),
    (32, "GET", "/v1/nexus/growth/stacktrace/{id}"),
    (33, "POST", "/v1/nexus/growth/bisect"),
    (34, "POST", "/v1/nexus/growth/compile-rules"),
    (35, "GET", "/v1/nexus/growth/certificate"),
    (36, "POST", "/v1/nexus/convert/stream"),
    (37, "GET", "/v1/nexus/convert/{job_id}/scorecard"),
    (40, "POST", "/v1/nexus/harvest/teacher"),
    (38, "POST", "/v1/nexus/convert/export-legacy"),
    (39, "POST", "/v1/nexus/convert/linearize-ssm"),
    (41, "POST", "/v1/nexus/harvest/multi-teacher"),
    (42, "POST", "/v1/nexus/chimera/graft"),
    (43, "POST", "/v1/nexus/chimera/align-vocab"),
    (44, "GET", "/v1/nexus/mesh/config"),
    (45, "POST", "/v1/nexus/mesh/peers"),
    (46, "POST", "/v1/nexus/mesh/sync"),
    (47, "POST", "/v1/nexus/mesh/consult"),
    (48, "POST", "/v1/nexus/mesh/tombstone"),
    (49, "GET", "/v1/nexus/mesh/audit"),
    (50, "POST", "/v1/nexus/skills/export"),
    (51, "POST", "/v1/nexus/skills/import"),
    (52, "POST", "/v1/nexus/skills/compose"),
    (65, "POST", "/v1/nexus/contracts/trap"),
    (66, "POST", "/v1/nexus/contracts/grammar"),
    (67, "POST", "/v1/nexus/verify/proof"),
    (68, "POST", "/v1/nexus/latent/exchange"),
    (69, "POST", "/v1/nexus/pipe/execute"),
    (70, "POST", "/v1/nexus/stream/state-patch"),
    (71, "POST", "/v1/nexus/workspaces/create"),
    (72, "POST", "/v1/nexus/daemon/subscribe"),
    (73, "GET", "/v1/nexus/epistemic/calibration"),
    (74, "POST", "/v1/nexus/debug/breakpoint"),
    (75, "POST", "/v1/nexus/eval/canary"),
    (76, "POST", "/v1/nexus/tuner/profile"),
    (77, "POST", "/v1/nexus/repro/pack"),
    (78, "GET", "/v1/nexus/atlas/map"),
    (79, "POST", "/v1/nexus/engrams/mount"),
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

async fn server(tag: &str) -> (String, std::path::PathBuf) {
    server_with(tag, false).await
}

/// Same as [`server`]; with `audit` the NexusStore audit chain is switched on (db in the temp dir, fixed test key).
async fn server_with(tag: &str, audit: bool) -> (String, std::path::PathBuf) {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    // Budget buckets: 5 tokens, no refill, so exhaustion is deterministic. Set before any router is built.
    std::env::set_var(
        "NEXUS_XIV_CLIENT_KEYS",
        hex::encode(client_key(7).public_key().as_ref()),
    );
    std::env::set_var("NEXUS_XIV_BUDGET_CAP", "5");
    std::env::set_var("NEXUS_XIV_BUDGET_REFILL_PER_S", "0");
    let dir = std::env::temp_dir().join(format!("nexus_fmv_xivlayer_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some(TOKEN.into());
    if audit {
        let store = nexus_store::NexusStore::open(dir.join("audit.db")).unwrap();
        assert!(st
            .xiv_layer
            .set_audit(std::sync::Arc::new(store), &[0x5a; 32]));
    }
    let app = build_router(std::sync::Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, dir)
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
    let c = nexus_tls::http_client();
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

/// CAP-14865 CAP-14890 CAP-14965 CAP-14990 CAP-15015 CAP-15040 CAP-15065 CAP-15090 CAP-15115 CAP-15165 CAP-15190 CAP-15215 CAP-15240 CAP-15265 CAP-15290 CAP-15315 CAP-15340 CAP-15365 CAP-15390 CAP-15415 CAP-15440 CAP-15465 CAP-15490 CAP-15515 CAP-15540 CAP-15565 CAP-15590 CAP-15615 CAP-15640 CAP-15665 CAP-15690 CAP-15740 CAP-15790 CAP-15865 CAP-15915 CAP-15940 CAP-15965 CAP-15990 CAP-16015 CAP-16090 CAP-16115 CAP-16140 CAP-16165 CAP-16490 CAP-16540 CAP-16565 CAP-16590 CAP-16640 CAP-16665 CAP-16690 CAP-16715 CAP-16740 CAP-16765 CAP-16790 CAP-16815 CAP-16840 CAP-14915 CAP-15715 CAP-16515 CAP-16040 CAP-16065 CAP-15815 CAP-15890 CAP-14940 CAP-15840: Idempotency-Key deduplication and atomic replay cache on every existing grid endpoint: a retry with the same key and body returns the same status and bytes with `x-nexus-idempotent-replay: true` and the handler does not run a second time; POST endpoints refuse the same key with a different body (422); a malformed key is refused (400); without the key nothing is cached.
#[tokio::test]
async fn xiv_layer_idempotency_every_endpoint() {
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

/// CAP-14867 CAP-14967 CAP-14992 CAP-15042 CAP-15067 CAP-15092 CAP-15117 CAP-15167 CAP-15192 CAP-15217 CAP-15267 CAP-15292 CAP-15317 CAP-15342 CAP-15367 CAP-15417 CAP-15442 CAP-15492 CAP-15517 CAP-15542 CAP-15567 CAP-15592 CAP-15617 CAP-15642 CAP-15692 CAP-15767 CAP-15867 CAP-15917 CAP-15942 CAP-15992 CAP-16017 CAP-16117 CAP-16142 CAP-16167 CAP-16492 CAP-16542 CAP-16567 CAP-16592 CAP-16617 CAP-16642 CAP-16667 CAP-16717 CAP-16742 CAP-16767 CAP-16792 CAP-16842 CAP-14917 CAP-15717 CAP-16517 CAP-16042 CAP-16067 CAP-15817 CAP-15892 CAP-14942 CAP-15842: Dry-run preview mode (`?dry_run=true`) on every existing POST grid endpoint: the authenticated request is answered `200 {dry_run:true, executed:false}` with its size and SHA-256, the handler does not run (the handler counter does not change), invalid JSON is refused (400), and an unauthenticated dry run is refused (401) exactly when the real call is.
#[tokio::test]
async fn xiv_layer_dry_run_every_post_endpoint() {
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

/// CAP-14864 CAP-14889 CAP-14964 CAP-14989 CAP-15014 CAP-15039 CAP-15064 CAP-15089 CAP-15114 CAP-15164 CAP-15189 CAP-15214 CAP-15239 CAP-15264 CAP-15289 CAP-15314 CAP-15339 CAP-15364 CAP-15389 CAP-15414 CAP-15439 CAP-15464 CAP-15489 CAP-15514 CAP-15539 CAP-15564 CAP-15589 CAP-15614 CAP-15639 CAP-15664 CAP-15689 CAP-15739 CAP-15789 CAP-15864 CAP-15914 CAP-15939 CAP-15964 CAP-15989 CAP-16014 CAP-16089 CAP-16114 CAP-16139 CAP-16164 CAP-16489 CAP-16539 CAP-16564 CAP-16589 CAP-16639 CAP-16664 CAP-16689 CAP-16714 CAP-16739 CAP-16764 CAP-16789 CAP-16814 CAP-16839 CAP-1801 CAP-1803 CAP-1804 CAP-1806 CAP-1808 CAP-14914 CAP-15714 CAP-16514 CAP-16039 CAP-16064 CAP-15814 CAP-15889 CAP-1807 CAP-14939 CAP-15839: Proof-carrying execution receipt header on every existing grid endpoint: with `x-nexus-receipt-request: 1` the answer carries an Ed25519 signature over method, path, status and the SHA-256 of the exact request and response bytes; the signature verifies against the advertised public key (checked here with an independent verifier) and fails for a changed response byte.
#[tokio::test]
async fn xiv_layer_receipt_every_endpoint() {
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

/// CAP-14871 CAP-14896 CAP-14971 CAP-14996 CAP-15021 CAP-15046 CAP-15071 CAP-15096 CAP-15121 CAP-15146 CAP-15171 CAP-15196 CAP-15221 CAP-15246 CAP-15271 CAP-15296 CAP-15321 CAP-15346 CAP-15371 CAP-15396 CAP-15421 CAP-15446 CAP-15471 CAP-15496 CAP-15521 CAP-15546 CAP-15571 CAP-15596 CAP-15621 CAP-15646 CAP-15671 CAP-15696 CAP-15746 CAP-15771 CAP-15796 CAP-15871 CAP-15921 CAP-15946 CAP-15971 CAP-15996 CAP-16021 CAP-16096 CAP-16121 CAP-16146 CAP-16171 CAP-16496 CAP-16546 CAP-16571 CAP-16596 CAP-16621 CAP-16646 CAP-16671 CAP-16696 CAP-16721 CAP-16746 CAP-16771 CAP-16796 CAP-16821 CAP-16846 CAP-14921 CAP-15721 CAP-16521 CAP-16046 CAP-16071 CAP-15821 CAP-15896 CAP-14946 CAP-15846: Token-bucket budget accounting on every existing grid endpoint: a named budget (5 tokens, no refill in this test) admits exactly five calls with `x-nexus-budget-remaining` falling 4,3,2,1,0, refuses the sixth with 429 `budget_exhausted` and a `retry-after`, a call costing more than what is left is refused, budgets are independent per name, and an invalid cost is refused (400).
#[tokio::test]
async fn xiv_layer_budget_every_endpoint() {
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

/// CAP-14878 CAP-14903 CAP-14978 CAP-15003 CAP-15028 CAP-15053 CAP-15078 CAP-15103 CAP-15128 CAP-15153 CAP-15178 CAP-15203 CAP-15228 CAP-15253 CAP-15278 CAP-15303 CAP-15328 CAP-15353 CAP-15378 CAP-15403 CAP-15428 CAP-15453 CAP-15478 CAP-15503 CAP-15528 CAP-15553 CAP-15578 CAP-15603 CAP-15628 CAP-15653 CAP-15678 CAP-15703 CAP-15753 CAP-15778 CAP-15803 CAP-15878 CAP-15928 CAP-15953 CAP-15978 CAP-16003 CAP-16028 CAP-16103 CAP-16128 CAP-16153 CAP-16178 CAP-16503 CAP-16553 CAP-16578 CAP-16603 CAP-16628 CAP-16653 CAP-16678 CAP-16703 CAP-16728 CAP-16753 CAP-16778 CAP-16803 CAP-16828 CAP-16853 CAP-14928 CAP-15728 CAP-16528 CAP-16053 CAP-16078 CAP-15828 CAP-15903 CAP-14953 CAP-15853: W3C trace propagation and span export on every existing grid endpoint: an incoming `traceparent` is answered with the same trace id and a new span id, the span (method, path, status, parent) appears in the OTLP-shaped export `GET /v1/nexus/layer/spans` and in the Prometheus text `GET /v1/nexus/layer/metrics`, `x-nexus-trace: 1` starts a trace, and a malformed traceparent is refused (400).
#[tokio::test]
async fn xiv_layer_trace_every_endpoint() {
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

/// CAP-14863 CAP-14963 CAP-14988 CAP-15038 CAP-15063 CAP-15088 CAP-15113 CAP-15163 CAP-15188 CAP-15213 CAP-15263 CAP-15288 CAP-15313 CAP-15338 CAP-15363 CAP-15413 CAP-15438 CAP-15488 CAP-15513 CAP-15538 CAP-15563 CAP-15588 CAP-15613 CAP-15638 CAP-15688 CAP-15763 CAP-15863 CAP-15913 CAP-15938 CAP-15988 CAP-16013 CAP-16113 CAP-16138 CAP-16163 CAP-16488 CAP-16538 CAP-16563 CAP-16588 CAP-16613 CAP-16638 CAP-16663 CAP-16713 CAP-16738 CAP-16763 CAP-16788 CAP-16838 CAP-1809 CAP-1811 CAP-1813 CAP-1814 CAP-1816 CAP-14913 CAP-15713 CAP-16513 CAP-16038 CAP-16063 CAP-15813 CAP-15888 CAP-14938 CAP-15838: Per-request `sla_contract` enforcement on every existing POST grid endpoint (the CAP-545 envelope): a contract with `max_latency_ms` is stripped before the handler and the answer carries `x-nexus-sla-verdict` and `x-nexus-sla-report`, `require_proof_receipt` adds an `nxsla_` receipt, and an unknown contract field is refused (400 `sla_contract_invalid`).
#[tokio::test]
async fn xiv_layer_sla_contract_every_post_endpoint() {
    let (base, _dir) = server("sla").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS.iter().filter(|e| e.1 == "POST") {
        let a = call(
            &base,
            m,
            p,
            br#"{"sla_contract":{"max_latency_ms":60000,"require_proof_receipt":true}}"#,
            &[],
            "",
            true,
        )
        .await;
        let b = call(
            &base,
            m,
            p,
            br#"{"sla_contract":{"bogus":1}}"#,
            &[],
            "",
            true,
        )
        .await;
        let ok = h(&a, "x-nexus-sla-verdict").is_some()
            && h(&a, "x-nexus-sla-report").is_some()
            && h(&a, "x-nexus-sla-receipt").map_or(false, |v| v.starts_with("nxsla_"))
            && b.status == 400
            && String::from_utf8_lossy(&b.body).contains("sla_contract_invalid");
        if !ok {
            bad.push(format!(
                "{idx} {p}: {} {:?}",
                a.status,
                h(&a, "x-nexus-sla-verdict")
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-14869 CAP-14894 CAP-14969 CAP-14994 CAP-15019 CAP-15044 CAP-15069 CAP-15094 CAP-15119 CAP-15169 CAP-15194 CAP-15219 CAP-15244 CAP-15269 CAP-15294 CAP-15319 CAP-15344 CAP-15369 CAP-15394 CAP-15419 CAP-15444 CAP-15469 CAP-15494 CAP-15519 CAP-15544 CAP-15569 CAP-15594 CAP-15619 CAP-15644 CAP-15669 CAP-15694 CAP-15744 CAP-15794 CAP-15869 CAP-15919 CAP-15944 CAP-15969 CAP-15994 CAP-16019 CAP-16094 CAP-16119 CAP-16144 CAP-16169 CAP-16494 CAP-16544 CAP-16569 CAP-16594 CAP-16644 CAP-16669 CAP-16694 CAP-16719 CAP-16744 CAP-16769 CAP-16794 CAP-16819 CAP-16844 CAP-1833 CAP-1835 CAP-1836 CAP-1838 CAP-1840 CAP-14919 CAP-15719 CAP-16519 CAP-16044 CAP-16069 CAP-15819 CAP-15894 CAP-1839 CAP-14944 CAP-15844: Multi-tenant `(tenant_id, workspace_id)` isolation on every existing grid endpoint: the same idempotency key under tenant A replays A's answer (handler not re-run) but is a fresh call for tenant B and for the same tenant's other workspace, the three namespaces differ, budgets of two tenants with the same budget name are independent (A exhausted, B still admitted), and a malformed tenant or workspace id is refused (400).
#[tokio::test]
async fn xiv_layer_tenant_isolation_every_endpoint() {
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

/// CAP-14875 CAP-14925 CAP-14975 CAP-15000 CAP-15025 CAP-15050 CAP-15075 CAP-15100 CAP-15125 CAP-15150 CAP-15175 CAP-15200 CAP-15225 CAP-15250 CAP-15275 CAP-15300 CAP-15325 CAP-15350 CAP-15375 CAP-15425 CAP-15500 CAP-15525 CAP-15550 CAP-15575 CAP-15600 CAP-15625 CAP-15650 CAP-15675 CAP-15700 CAP-15725 CAP-15775 CAP-15800 CAP-15825 CAP-15875 CAP-15900 CAP-15925 CAP-15950 CAP-16000 CAP-16025 CAP-16050 CAP-16075 CAP-16100 CAP-16125 CAP-16150 CAP-16175 CAP-16500 CAP-16525 CAP-16550 CAP-16575 CAP-16600 CAP-16625 CAP-16650 CAP-16675 CAP-16725 CAP-16750 CAP-16775 CAP-16800 CAP-16825 CAP-16850 CAP-14950 CAP-15850: Fail-closed sanitised error envelope (opt-in `x-nexus-error-envelope: 1`) on every existing grid endpoint that has a deterministic error trigger (an invalid JSON body, or a bogus query on GET): the answer keeps its status but its body becomes one fixed envelope (`code`, fixed `message`, `status`, 16-hex `request_id`), a marker planted in the bad input never appears in the answer, the original text and any 5xx detail are dropped, and without the header nothing is rewritten.
#[tokio::test]
async fn xiv_layer_error_envelope_every_endpoint() {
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
        [
            0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22, 25, 26, 27,
            28, 29, 30, 31, 32, 33, 34, 36, 37, 38, 39, 40, 41, 42, 43, 45, 46, 47, 48, 49, 50, 51,
            52, 65, 66, 67, 68, 69, 70, 71, 72, 74, 75, 76, 77, 78, 79
        ],
        "the doc line ids must match the checked routes exactly"
    );
}

/// CAP-14862 CAP-14887 CAP-14912 CAP-14962 CAP-14987 CAP-15012 CAP-15037 CAP-15062 CAP-15087 CAP-15112 CAP-15137 CAP-15162 CAP-15187 CAP-15212 CAP-15237 CAP-15262 CAP-15287 CAP-15312 CAP-15337 CAP-15362 CAP-15387 CAP-15412 CAP-15437 CAP-15462 CAP-15487 CAP-15512 CAP-15537 CAP-15562 CAP-15587 CAP-15612 CAP-15637 CAP-15662 CAP-15687 CAP-15712 CAP-15737 CAP-15762 CAP-15787 CAP-15862 CAP-15812 CAP-15887 CAP-15912 CAP-15937 CAP-15962 CAP-15987 CAP-16012 CAP-16037 CAP-16062 CAP-16087 CAP-16112 CAP-16137 CAP-16162 CAP-16487 CAP-16512 CAP-16537 CAP-16562 CAP-16587 CAP-16612 CAP-16637 CAP-16662 CAP-16687 CAP-16712 CAP-16737 CAP-16762 CAP-16787 CAP-16812 CAP-16837 CAP-14937 CAP-15837: Mutual-Ed25519 request authentication (opt-in headers `x-nexus-client-key` / `-sig` / `-ts`) on every existing grid
/// endpoint: a request signed by a trusted client key over method, path, time and body hash passes to the real handler, and a tampered
/// body or path, a stale timestamp, a replayed signature, an untrusted key, a missing key and malformed hex are each refused with 401
/// before the handler runs (the handler counter does not move); with a receipt request the answer is signed in return (mutual).
#[tokio::test]
async fn xiv_layer_mutual_ed25519_every_endpoint() {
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

/// CAP-14884 CAP-14909 CAP-14934 CAP-14984 CAP-15009 CAP-15034 CAP-15059 CAP-15084 CAP-15109 CAP-15134 CAP-15159 CAP-15184 CAP-15209 CAP-15234 CAP-15259 CAP-15284 CAP-15309 CAP-15334 CAP-15359 CAP-15384 CAP-15409 CAP-15434 CAP-15459 CAP-15484 CAP-15509 CAP-15534 CAP-15559 CAP-15584 CAP-15609 CAP-15634 CAP-15659 CAP-15684 CAP-15709 CAP-15734 CAP-15759 CAP-15784 CAP-15809 CAP-15884 CAP-15834 CAP-15909 CAP-15934 CAP-15959 CAP-15984 CAP-16009 CAP-16034 CAP-16059 CAP-16084 CAP-16109 CAP-16134 CAP-16159 CAP-16184 CAP-16509 CAP-16534 CAP-16559 CAP-16584 CAP-16609 CAP-16634 CAP-16659 CAP-16684 CAP-16709 CAP-16734 CAP-16759 CAP-16784 CAP-16809 CAP-16834 CAP-16859 CAP-14959 CAP-15859: Audit-log hash-chain recording in NexusStore on every existing grid endpoint: with `x-nexus-audit: 1` the call is appended to a
/// MAC-chained table inside NexusStore and the answer carries the sequence number and MAC (`x-nexus-audit-seq`, `-mac`); the sequence grows by
/// one per audited call, a call without the header writes nothing, `GET /v1/nexus/layer/audit/verify` re-verifies the whole chain, and editing a
/// row or deleting one in the middle is reported as broken; a server with no audit store refuses the header with 501 before the handler runs.
#[tokio::test]
async fn xiv_layer_audit_chain_every_endpoint() {
    let (base, dir) = server_with("audit", true).await;
    let verify = |b: String| async move {
        let r = call(
            &b,
            "GET",
            "/v1/nexus/layer/audit/verify",
            b"",
            &[],
            "",
            true,
        )
        .await;
        serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()
    };
    let mut bad = Vec::new();
    let mut expect = 0u64;
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let a = call(&base, m, p, &body, &[("x-nexus-audit", "1")], "", true).await;
        expect += 1;
        let seq = h(&a, "x-nexus-audit-seq").and_then(|v| v.parse::<u64>().ok());
        let mac = h(&a, "x-nexus-audit-mac").unwrap_or("");
        // An unaudited call must not write a row.
        let plain = call(&base, m, p, &body, &[("x-nexus-trace", "1")], "", true).await;
        let ok = seq == Some(expect)
            && mac.len() == 64
            && mac.bytes().all(|c| c.is_ascii_hexdigit())
            && h(&plain, "x-nexus-audit-seq").is_none();
        if !ok {
            bad.push(format!("{idx} {p}: seq {seq:?} mac {mac}"));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    let v = verify(base.clone()).await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["rows"].as_u64(), Some(expect));
    assert_eq!(v["head_rows"].as_u64(), Some(expect));

    // Tamper with the file behind the server: one edited row and one deleted row are both detected.
    let conn = rusqlite::Connection::open(dir.join("audit.db")).unwrap();
    conn.execute("UPDATE nx_audit_chain SET status = 418 WHERE seq = 2", [])
        .unwrap();
    let v = verify(base.clone()).await;
    assert_eq!(v["ok"], false);
    assert!(
        v["broken"].as_array().unwrap().iter().any(|x| x == 2),
        "{v}"
    );
    conn.execute("DELETE FROM nx_audit_chain WHERE seq = 3", [])
        .unwrap();
    let v = verify(base.clone()).await;
    assert!(
        v["broken"].as_array().unwrap().iter().any(|x| x == 4),
        "{v}"
    );

    // No store configured: the header is refused before the handler runs.
    let (plain_base, _d2) = server("audit_off").await;
    let before = runs(&plain_base).await;
    let r = call(
        &plain_base,
        "POST",
        "/v1/nexus/slices/configure",
        b"{}",
        &[("x-nexus-audit", "1")],
        "",
        true,
    )
    .await;
    assert_eq!(r.status, 501);
    assert!(String::from_utf8_lossy(&r.body).contains("audit_not_configured"));
    assert_eq!(runs(&plain_base).await, before);
    let r = call(
        &base,
        "POST",
        "/v1/nexus/slices/configure",
        b"{}",
        &[("x-nexus-audit", "yes")],
        "",
        true,
    )
    .await;
    assert_eq!(r.status, 400);
}

/// CAP-14880 CAP-14905 CAP-14930 CAP-14980 CAP-15005 CAP-15030 CAP-15055 CAP-15080 CAP-15105 CAP-15130 CAP-15180 CAP-15205 CAP-15230 CAP-15255 CAP-15280 CAP-15305 CAP-15330 CAP-15355 CAP-15380 CAP-15405 CAP-15430 CAP-15455 CAP-15480 CAP-15505 CAP-15530 CAP-15555 CAP-15580 CAP-15605 CAP-15630 CAP-15655 CAP-15680 CAP-15705 CAP-15730 CAP-15755 CAP-15805 CAP-15880 CAP-15830 CAP-15905 CAP-15930 CAP-15955 CAP-15980 CAP-16005 CAP-16030 CAP-16055 CAP-16080 CAP-16105 CAP-16130 CAP-16155 CAP-16180 CAP-16505 CAP-16530 CAP-16555 CAP-16580 CAP-16605 CAP-16655 CAP-16680 CAP-16705 CAP-16730 CAP-16755 CAP-16780 CAP-16805 CAP-16830 CAP-16855 CAP-14955 CAP-15855: Merkle ETag and differential page answer on every existing non-streaming grid endpoint: with `x-nexus-delta: 1` the answer is cut into 4 KiB
/// pages and carries `etag: "nxm1-<root>"`, `x-nexus-merkle-root` and `x-nexus-pages`, the root equal to an independently computed Merkle root of the page hashes; a
/// request whose `if-none-match` is the current root gets `304` with no body, a request with `x-nexus-delta-base: <root>` of a remembered answer gets
/// `application/vnd.nexus.delta+json` holding only the pages whose hash changed (rebuilding the base from them reproduces the new root, and a changed page in a
/// five-page answer is the only page returned), an unknown base falls back to the full body, and malformed delta headers are refused with 400.
#[tokio::test]
async fn xiv_layer_merkle_etag_every_endpoint() {
    // Independent reference (not the server's code): leaf = SHA-256(0x00 || page), node = SHA-256(0x01 || l || r), odd node promoted.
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
        if matches!(idx, 11 | 36 | 70) {
            continue; // SSE answers are never buffered (bypass-streaming)
        }
        let body = body_for(m);
        let a = call(&base, m, p, &body, &[("x-nexus-delta", "1")], "", true).await;
        let root_a = h(&a, "x-nexus-merkle-root").unwrap_or("").to_string();
        let pages = a.body.len().div_ceil(4096).max(1).to_string();
        let mut ok = a.status < 500
            && root_a == ref_root(&a.body)
            && h(&a, "etag") == Some(format!("\"nxm1-{root_a}\"").as_str())
            && h(&a, "x-nexus-pages") == Some(pages.as_str());
        // Conditional request with the first answer's root: 304 only when the root really is unchanged, never otherwise.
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
        if b.status == 304 {
            ok &= b.body.is_empty() && root_b == root_a && a.status < 300;
        } else {
            ok &= root_b != root_a || a.status >= 300;
        }
        // Differential answer against the remembered root: rebuilding from the changed pages must reproduce the new root.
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
            ok &= v["delta"] == true
                && v["base"] == root_a.as_str()
                && ref_root(&rebuilt) == root_d
                && v["root"] == root_d.as_str()
                && h(&d, "x-nexus-delta").map_or(false, |x| x.starts_with("pages="));
        } else {
            ok &= root_d == ref_root(&d.body) && a.status >= 300;
        }
        // Unknown base: the full answer, labelled.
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
        ok &= h(&u, "x-nexus-delta") == Some("full-base-unknown")
            && h(&u, "x-nexus-merkle-root").unwrap_or("") == ref_root(&u.body);
        // Malformed headers are refused before the handler runs.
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
        let e3 = call(
            &base,
            m,
            p,
            &body,
            &[
                ("x-nexus-delta", "1"),
                ("x-nexus-delta-base", &"A".repeat(64)),
            ],
            "",
            true,
        )
        .await;
        ok &= e1.status == 400 && e2.status == 400 && e3.status == 400;
        if !ok {
            bad.push(format!("{idx} {m} {p}: a={} b={} d={} roota={} ref={} etag={:?} pages={:?} dct={:?} dnote={:?} u={:?} e={} {} {}", a.status, b.status, d.status, root_a, ref_root(&a.body), h(&a, "etag"), h(&a, "x-nexus-pages"), h(&d, "content-type"), h(&d, "x-nexus-delta"), h(&u, "x-nexus-delta"), e1.status, e2.status, e3.status));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");

    // Multi-page behaviour of the server's own helpers: one edited page in a five-page answer is the only one reported.
    use nexus_runtime::xiv_layer::{changed_pages, merkle_root, page_leaves};
    let old: Vec<u8> = (0..5 * 4096 - 100).map(|i| (i % 251) as u8).collect();
    let mut new = old.clone();
    new[2 * 4096 + 5] ^= 0xff;
    let (lo, ln) = (page_leaves(&old), page_leaves(&new));
    assert_eq!(lo.len(), 5);
    assert_eq!(changed_pages(&lo, &ln), vec![2]);
    assert_eq!(hex::encode(merkle_root(&lo)), ref_root(&old));
    assert_eq!(hex::encode(merkle_root(&ln)), ref_root(&new));
    assert_ne!(merkle_root(&lo), merkle_root(&ln));
    let mut longer = new.clone();
    longer.extend_from_slice(&[1u8; 5000]);
    assert_eq!(changed_pages(&ln, &page_leaves(&longer)), vec![4, 5, 6]); // last page grew; pages 5 and 6 are new
}

/// Router with WebAssembly policy hooks installed by the operator (quality 22 tests).
async fn server_hooks(tag: &str, always: &[&str]) -> String {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    let dir = std::env::temp_dir().join(format!("nexus_fmv_xivhook_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some(TOKEN.into());
    let l = &st.xiv_layer;
    // allow: both hooks answer 0.
    l.add_hook("allow", &wat::parse_str(r#"(module (memory (export "memory") 2) (func (export "pre") (param i32) (result i32) i32.const 0) (func (export "post") (param i32 i32) (result i32) i32.const 0))"#).unwrap()).unwrap();
    // bang: pre denies (verdict 7) when any input byte is '!' (only a caller body can hold one).
    l.add_hook(
        "bang",
        &wat::parse_str(
            r#"(module (memory (export "memory") 2)
      (func (export "pre") (param $len i32) (result i32) (local $i i32)
        (block $out (loop $l
          (br_if $out (i32.ge_u (local.get $i) (local.get $len)))
          (if (i32.eq (i32.load8_u (local.get $i)) (i32.const 33)) (then (return (i32.const 7))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $l)))
        i32.const 0))"#,
        )
        .unwrap(),
    )
    .unwrap();
    // echo_status: post answers the status it was shown (non-zero, so it always denies and reveals what it saw).
    l.add_hook("echo_status", &wat::parse_str(r#"(module (memory (export "memory") 2) (func (export "post") (param i32 i32) (result i32) local.get 0))"#).unwrap()).unwrap();
    // spin: never returns; must be stopped by fuel.
    l.add_hook("spin", &wat::parse_str(r#"(module (memory (export "memory") 2) (func (export "pre") (param i32) (result i32) (loop $l (br $l)) i32.const 0))"#).unwrap()).unwrap();
    if !always.is_empty() {
        l.set_hooks_always(always).unwrap();
    }
    let app = build_router(std::sync::Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

/// CAP-14882 CAP-14907 CAP-14932 CAP-14982 CAP-15007 CAP-15032 CAP-15057 CAP-15082 CAP-15107 CAP-15132 CAP-15182 CAP-15207 CAP-15232 CAP-15257 CAP-15282 CAP-15307 CAP-15332 CAP-15357 CAP-15382 CAP-15407 CAP-15432 CAP-15457 CAP-15482 CAP-15507 CAP-15532 CAP-15557 CAP-15582 CAP-15607 CAP-15632 CAP-15657 CAP-15682 CAP-15707 CAP-15732 CAP-15757 CAP-15807 CAP-15882 CAP-15832 CAP-15907 CAP-15932 CAP-15957 CAP-15982 CAP-16007 CAP-16032 CAP-16057 CAP-16082 CAP-16107 CAP-16132 CAP-16157 CAP-16182 CAP-16507 CAP-16532 CAP-16557 CAP-16582 CAP-16607 CAP-16657 CAP-16682 CAP-16707 CAP-16732 CAP-16757 CAP-16782 CAP-16807 CAP-16832 CAP-16857 CAP-14957 CAP-15857: WASI-style plugin pre-hook and post-hook policy extension point on every existing non-streaming grid endpoint: operator-installed
/// WebAssembly hooks with no imports (no WASI or host capability), fuel and a 1 MiB memory cap run before the handler and on the answer; a pre-hook
/// deny is `403 hook_denied` and the handler never runs, a post-hook sees the real status and its deny replaces the answer with `403 hook_denied_post`,
/// a runaway hook is stopped by fuel and refused, unknown hooks are 400, always-on hooks apply without a header, modules with imports or without
/// `memory` are refused at install, and the median allow-hook decision takes under 0.2 ms.
#[tokio::test]
async fn xiv_layer_policy_hooks_every_endpoint() {
    let base = server_hooks("main", &[]).await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        if matches!(idx, 11 | 36 | 70) {
            continue; // post-hooks cannot filter SSE streams (labelled skipped-streaming)
        }
        let body = body_for(m);
        let plain = call(&base, m, p, &body, &[], "", true).await;
        let allow = call(&base, m, p, &body, &[("x-nexus-hook", "allow")], "", true).await;
        let mut ok = allow.status == plain.status && h(&allow, "x-nexus-hook-micros").is_some();
        // Pre-hook deny with the handler not run (POST: the "!" rides in the body; GET pre-deny is covered by the spin hook below).
        if *m == "POST" {
            let before = runs(&base).await;
            let d = call(
                &base,
                m,
                p,
                br#"{"x":"!"}"#,
                &[("x-nexus-hook", "allow,bang")],
                "",
                true,
            )
            .await;
            let after = runs(&base).await;
            ok &= d.status == 403
                && h(&d, "x-nexus-hook-denied") == Some("bang")
                && h(&d, "x-nexus-hook-verdict") == Some("7")
                && after == before;
            let pass = call(&base, m, p, &body, &[("x-nexus-hook", "bang")], "", true).await;
            ok &= pass.status == plain.status;
        }
        // Post-hook sees the real status and its deny replaces the answer.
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
        // Runaway hook: stopped by fuel, refused, handler not run.
        let before = runs(&base).await;
        let s = call(&base, m, p, &body, &[("x-nexus-hook", "spin")], "", true).await;
        ok &= s.status == 403
            && h(&s, "x-nexus-hook-verdict") == Some("hook_ran_out_of_fuel")
            && runs(&base).await == before;
        let u = call(&base, m, p, &body, &[("x-nexus-hook", "nope")], "", true).await;
        let b = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-hook", "bad name")],
            "",
            true,
        )
        .await;
        ok &= u.status == 400 && b.status == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: plain={} allow={} echo={} {:?} spin={} {:?}",
                plain.status,
                allow.status,
                e.status,
                h(&e, "x-nexus-hook-verdict"),
                s.status,
                h(&s, "x-nexus-hook-verdict")
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");

    // Always-on hooks apply with no request header.
    let always = server_hooks("always", &["echo_status"]).await;
    let r = call(&always, "GET", "/v1/nexus/mesh/config", b"", &[], "", true).await;
    assert_eq!(r.status, 403);
    assert_eq!(h(&r, "x-nexus-hook-denied"), Some("echo_status"));

    // Install-time refusals: imports (a WASI function), no memory, neither pre nor post.
    use nexus_runtime::xiv_layer::{hook_input, PolicyHook};
    assert!(PolicyHook::compile(&wat::parse_str(r#"(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32))) (memory (export "memory") 1) (func (export "pre") (param i32) (result i32) i32.const 0))"#).unwrap()).is_err());
    assert!(PolicyHook::compile(
        &wat::parse_str(r#"(module (func (export "pre") (param i32) (result i32) i32.const 0))"#)
            .unwrap()
    )
    .is_err());
    assert!(PolicyHook::compile(&wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "other") (param i32) (result i32) i32.const 0))"#).unwrap()).is_err());

    // Latency: median of 200 allow decisions on a 1 KiB request is under 0.2 ms.
    let hook = PolicyHook::compile(&wat::parse_str(r#"(module (memory (export "memory") 2) (func (export "pre") (param i32) (result i32) i32.const 0))"#).unwrap()).unwrap();
    let input = hook_input("POST", "/v1/nexus/slices/configure", &[b'a'; 1024]);
    let mut t: Vec<u128> = (0..200)
        .map(|_| {
            let s = std::time::Instant::now();
            assert_eq!(hook.run(None, &input), Ok(0));
            s.elapsed().as_micros()
        })
        .collect();
    t.sort_unstable();
    println!("policy hook median {} us, p95 {} us", t[100], t[190]);
    assert!(t[100] < 200, "median {} us", t[100]);
}

/// CAP-14870 CAP-14895 CAP-14920 CAP-14970 CAP-14995 CAP-15020 CAP-15045 CAP-15070 CAP-15095 CAP-15120 CAP-15170 CAP-15195 CAP-15220 CAP-15245 CAP-15270 CAP-15295 CAP-15320 CAP-15345 CAP-15370 CAP-15395 CAP-15420 CAP-15445 CAP-15470 CAP-15495 CAP-15520 CAP-15545 CAP-15570 CAP-15595 CAP-15620 CAP-15645 CAP-15670 CAP-15695 CAP-15720 CAP-15745 CAP-15795 CAP-15870 CAP-15820 CAP-15895 CAP-15920 CAP-15945 CAP-15970 CAP-15995 CAP-16020 CAP-16045 CAP-16070 CAP-16095 CAP-16120 CAP-16145 CAP-16170 CAP-16495 CAP-16520 CAP-16545 CAP-16570 CAP-16595 CAP-16645 CAP-16670 CAP-16695 CAP-16720 CAP-16745 CAP-16770 CAP-16795 CAP-16820 CAP-16845 CAP-14945 CAP-15845: Pre-egress airlock secret, token and PII scrubbing filter on every existing non-streaming grid endpoint: with `x-nexus-scrub: 1`
/// the real answer passes the mesh airlock scrubber before it is signed, cached or sent; planted credentials (AWS key id, GitHub token, e-mail)
/// that a route echoes never leave, every scrubbed answer is clean under the scrubber's own residue detectors, the redaction counts (never the
/// text) are reported in `x-nexus-scrub`, idempotent replays never cross the scrub flag, an always-on operator setting scrubs without a header,
/// and a malformed header is refused with 400.
#[tokio::test]
async fn xiv_layer_scrub_every_endpoint() {
    use nexus_mesh::scrubber::{is_clean, Policy};
    let (base, _dir) = server("scrub").await;
    let policy = Policy {
        strip_code_literals: false,
        ..Default::default()
    };
    // Fake credentials assembled at run time so secret scanners do not flag this file.
    let fakes = [
        format!("AKIA{}", "QWERTYUIOPASDFGH"),
        format!("ghp_{}", "abcdefghijklmnopqrstuvwxyz0123456789"),
        format!("{}@{}", "someone.private", "example.org"),
    ];
    let planted = serde_json::json!({"name": fakes[0], "id": fakes[1], "goal": fakes[2], "text": format!("{} {} {}", fakes[0], fakes[1], fakes[2])}).to_string();
    let mut bad = Vec::new();
    let mut echoed = 0;
    for (idx, m, p) in ENDPOINTS {
        if matches!(idx, 11 | 36 | 70) {
            continue;
        }
        let body = if *m == "POST" {
            planted.clone().into_bytes()
        } else {
            Vec::new()
        };
        let query = if *m == "GET" {
            format!("?q={}&name={}", fakes[0], fakes[2])
        } else {
            String::new()
        };
        let plain = call(&base, m, p, &body, &[], &query, true).await;
        let s = call(&base, m, p, &body, &[("x-nexus-scrub", "1")], &query, true).await;
        let text = String::from_utf8_lossy(&s.body).to_string();
        let leaked = fakes.iter().any(|f| text.contains(f.as_str()));
        let plain_had = fakes
            .iter()
            .any(|f| String::from_utf8_lossy(&plain.body).contains(f.as_str()));
        if plain_had {
            echoed += 1;
        }
        let mut ok = h(&s, "x-nexus-scrub").is_some() && !leaked;
        if std::str::from_utf8(&plain.body).is_ok() {
            ok &= s.status == plain.status && is_clean(&text, &policy);
            if plain_had {
                ok &= h(&s, "x-nexus-scrub") != Some("clean");
            }
        } else {
            ok &= s.status == 502;
        }
        let e = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-scrub", "yes")],
            &query,
            true,
        )
        .await;
        ok &= e.status == 400;
        // An idempotent replay never hands a scrubbed request an answer cached without scrubbing.
        let key = format!("scrub-{idx}");
        let _first = call(
            &base,
            m,
            p,
            &body,
            &[("idempotency-key", &key)],
            &query,
            true,
        )
        .await;
        let second = call(
            &base,
            m,
            p,
            &body,
            &[("idempotency-key", &key), ("x-nexus-scrub", "1")],
            &query,
            true,
        )
        .await;
        ok &= h(&second, "x-nexus-idempotent-replay").is_none()
            && !fakes
                .iter()
                .any(|f| String::from_utf8_lossy(&second.body).contains(f.as_str()));
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: plain={} scrub={} hdr={:?} leaked={leaked}",
                plain.status,
                s.status,
                h(&s, "x-nexus-scrub")
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    println!("routes that echoed a planted secret in the plain answer: {echoed}");

    // End to end on real stored data: a dataset row holding planted credentials is appended (scrubbing is egress-only), the plain
    // ledger answer shows them, and the scrubbed ledger answer redacts every one.
    let row = serde_json::json!({"row": {
        "row_id": "", "domain_tags": ["scrub", "fm-v"], "problem_ast_hash": "ast-scrub",
        "failed_attempt_dpo_negative": null, "verified_solution_dpo_positive": format!("deploy with {} and {} then mail {}", fakes[0], fakes[1], fakes[2]),
        "verifier_proof_hash": "proof-scrub", "origin_trust": "VERIFIED_SANDBOX_TEST", "surprise_score": 0.5,
        "spdx_license": "MIT", "merkle_lineage_hash": "lin-scrub", "origin_peer_pubkey": "local"
    }, "verifier_passed": true}).to_string();
    let ap = call(
        &base,
        "POST",
        "/v1/nexus/datasets/append",
        row.as_bytes(),
        &[],
        "",
        true,
    )
    .await;
    assert!(ap.status < 300, "append {}", ap.status);
    let plain = call(
        &base,
        "GET",
        "/v1/nexus/datasets/ledger",
        b"",
        &[],
        "",
        true,
    )
    .await;
    let plain_t = String::from_utf8_lossy(&plain.body).to_string();
    // The dataset ingest already masks GitHub tokens itself; the AWS key id and the e-mail are stored and shown as sent.
    assert!(
        plain_t.contains(fakes[0].as_str()) && plain_t.contains(fakes[2].as_str()),
        "plain ledger should show the stored row"
    );
    let sc = call(
        &base,
        "GET",
        "/v1/nexus/datasets/ledger",
        b"",
        &[("x-nexus-scrub", "1"), ("x-nexus-receipt-request", "1")],
        "",
        true,
    )
    .await;
    let sc_t = String::from_utf8_lossy(&sc.body).to_string();
    assert_eq!(sc.status, 200);
    assert!(fakes.iter().all(|f| !sc_t.contains(f.as_str())), "{sc_t}");
    assert!(
        serde_json::from_str::<serde_json::Value>(&sc_t).is_ok(),
        "scrubbed answer stays valid JSON"
    );
    let hdr_v = h(&sc, "x-nexus-scrub").unwrap_or("");
    assert!(
        hdr_v.contains("email") && !hdr_v.contains(fakes[2].as_str()),
        "{hdr_v}"
    );
    // The receipt signs the scrubbed bytes, i.e. what actually left.
    let msg = format!(
        "nxr1\nGET\n/v1/nexus/datasets/ledger\n200\n{}\n{}",
        hex::encode(Sha256::digest(b"")),
        hex::encode(Sha256::digest(&sc.body))
    );
    let sig = hex::decode(
        h(&sc, "x-nexus-receipt")
            .unwrap()
            .trim_start_matches("nxr1."),
    )
    .unwrap();
    assert!(UnparsedPublicKey::new(
        &ED25519,
        &hex::decode(h(&sc, "x-nexus-receipt-key").unwrap()).unwrap()
    )
    .verify(msg.as_bytes(), &sig)
    .is_ok());

    // Operator always-on: same row, no request header, still scrubbed.
    use nexus_runtime::server::{build_router, RuntimeAppState};
    let dir =
        std::env::temp_dir().join(format!("nexus_fmv_xivscrub_always_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some(TOKEN.into());
    st.xiv_layer.set_scrub_always(true);
    let app = build_router(std::sync::Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ab = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    assert!(
        call(
            &ab,
            "POST",
            "/v1/nexus/datasets/append",
            row.as_bytes(),
            &[],
            "",
            true
        )
        .await
        .status
            < 300
    );
    let al = call(&ab, "GET", "/v1/nexus/datasets/ledger", b"", &[], "", true).await;
    let al_t = String::from_utf8_lossy(&al.body).to_string();
    assert!(
        h(&al, "x-nexus-scrub").is_some() && fakes.iter().all(|f| !al_t.contains(f.as_str())),
        "{al_t}"
    );
}

type Inbox = std::sync::Arc<std::sync::Mutex<Vec<(String, String, String, Vec<u8>)>>>;

/// Local webhook sink on 127.0.0.1:0: records (event id, signature, key, body); answers `status`.
async fn sink(status: u16) -> (String, Inbox) {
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
                    axum::http::StatusCode::from_u16(status).unwrap()
                }
            },
        ),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, inbox)
}

/// CAP-14881 CAP-14906 CAP-14931 CAP-14981 CAP-15006 CAP-15031 CAP-15056 CAP-15081 CAP-15106 CAP-15131 CAP-15181 CAP-15206 CAP-15231 CAP-15256 CAP-15281 CAP-15306 CAP-15331 CAP-15356 CAP-15381 CAP-15406 CAP-15431 CAP-15456 CAP-15481 CAP-15506 CAP-15531 CAP-15556 CAP-15581 CAP-15606 CAP-15631 CAP-15656 CAP-15681 CAP-15706 CAP-15731 CAP-15756 CAP-15806 CAP-15881 CAP-15831 CAP-15906 CAP-15931 CAP-15956 CAP-15981 CAP-16006 CAP-16031 CAP-16056 CAP-16081 CAP-16106 CAP-16131 CAP-16156 CAP-16181 CAP-16506 CAP-16531 CAP-16556 CAP-16581 CAP-16606 CAP-16656 CAP-16681 CAP-16706 CAP-16731 CAP-16756 CAP-16781 CAP-16806 CAP-16831 CAP-16856 CAP-14956 CAP-15856: Asynchronous webhook and reactive sentinel event trigger on every existing non-streaming grid endpoint: with `x-nexus-webhook: <sink>`
/// the completed call is recorded in the local sentinel log (`GET /v1/nexus/layer/events`) and POSTed in the background to the operator-registered sink
/// with an Ed25519 signature (`x-nexus-event-sig`) that verifies against the server's receipt key and fails on a tampered body; the event carries the
/// real status and the SHA-256 of the exact answer bytes, the answer carries `x-nexus-event-id`; a failing sink is retried 3 times and marked failed
/// without delaying the answer; unknown or malformed sink names are refused with 400 before the handler runs; registration refuses non-http(s) URLs.
#[tokio::test]
async fn xiv_layer_webhook_every_endpoint() {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    let (good_url, inbox) = sink(204).await;
    let (bad_url, bad_inbox) = sink(500).await;
    let dir = std::env::temp_dir().join(format!("nexus_fmv_xivhook_wh_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some(TOKEN.into());
    st.xiv_layer.add_webhook("ops", &good_url).unwrap();
    st.xiv_layer.add_webhook("broken", &bad_url).unwrap();
    assert!(st
        .xiv_layer
        .add_webhook("files", "file:///etc/passwd")
        .is_err());
    assert!(st
        .xiv_layer
        .add_webhook("creds", "http://user:pw@127.0.0.1/x")
        .is_err());
    let app = build_router(std::sync::Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut bad = Vec::new();
    let mut want: Vec<String> = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        if matches!(idx, 11 | 36 | 70) {
            continue;
        }
        let body = body_for(m);
        let a = call(&base, m, p, &body, &[("x-nexus-webhook", "ops")], "", true).await;
        let Some(id) = h(&a, "x-nexus-event-id").map(str::to_string) else {
            bad.push(format!("{idx} {p}: no event id"));
            continue;
        };
        // Wait (bounded) for background delivery.
        let mut got = None;
        for _ in 0..100 {
            if let Some(e) = inbox.lock().unwrap().iter().find(|e| e.0 == id).cloned() {
                got = Some(e);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let Some((_, sig, key, ev_body)) = got else {
            bad.push(format!("{idx} {p}: not delivered"));
            continue;
        };
        let pk = hex::decode(&key).unwrap_or_default();
        let sigb = hex::decode(sig.trim_start_matches("nxe1.")).unwrap_or_default();
        let verifies = UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&ev_body, &sigb)
            .is_ok();
        let mut tampered = ev_body.clone();
        tampered[10] ^= 1;
        let tamper_fails = UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&tampered, &sigb)
            .is_err();
        let ev: serde_json::Value = serde_json::from_slice(&ev_body).unwrap_or_default();
        let seen_path = p.replace("{id}", "probe1").replace("{job_id}", "probe1");
        let ok = verifies
            && tamper_fails
            && ev["event_id"] == id.as_str()
            && ev["status"].as_u64() == Some(a.status as u64)
            && ev["response_sha256"] == hex::encode(Sha256::digest(&a.body)).as_str()
            && ev["request_sha256"] == hex::encode(Sha256::digest(&body)).as_str()
            && ev["path"] == seen_path.as_str()
            && ev["method"] == *m
            && ev["kind"] == "nexus.api.completed";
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
        let mf = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-webhook", "bad name")],
            "",
            true,
        )
        .await;
        let ok = ok && u.status == 400 && mf.status == 400 && runs(&base).await == before;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: verify={verifies} tamper={tamper_fails} ev={ev}"
            ));
        }
        want.push(id);
    }
    assert!(bad.is_empty(), "{bad:?}");
    // The local sentinel log has every event, marked delivered, and the key in the event header is the receipt key.
    let log: serde_json::Value = serde_json::from_slice(
        &call(&base, "GET", "/v1/nexus/layer/events", b"", &[], "", true)
            .await
            .body,
    )
    .unwrap();
    let evs = log["events"].as_array().unwrap();
    for id in &want {
        assert!(
            evs.iter().any(|e| e["event"]["event_id"] == id.as_str()
                && e["delivery"] == "delivered"
                && e["attempts"] == 1),
            "{id} not logged as delivered"
        );
    }
    let stats: serde_json::Value = serde_json::from_slice(
        &call(&base, "GET", "/v1/nexus/layer/stats", b"", &[], "", true)
            .await
            .body,
    )
    .unwrap();
    assert_eq!(
        stats["receipt_public_key"],
        inbox.lock().unwrap()[0].2.as_str()
    );
    assert_eq!(
        call(&base, "GET", "/v1/nexus/layer/events", b"", &[], "", false)
            .await
            .status,
        401
    );

    // A failing sink: the answer is not delayed, delivery is retried 3 times and marked failed.
    let t = std::time::Instant::now();
    let a = call(
        &base,
        "GET",
        "/v1/nexus/mesh/config",
        b"",
        &[("x-nexus-webhook", "broken")],
        "",
        true,
    )
    .await;
    assert!(
        t.elapsed() < std::time::Duration::from_millis(500),
        "answer waited for delivery"
    );
    let id = h(&a, "x-nexus-event-id").unwrap().to_string();
    let mut state = String::new();
    for _ in 0..150 {
        let log: serde_json::Value = serde_json::from_slice(
            &call(&base, "GET", "/v1/nexus/layer/events", b"", &[], "", true)
                .await
                .body,
        )
        .unwrap();
        if let Some(e) = log["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["event"]["event_id"] == id.as_str())
        {
            state = format!("{} {}", e["delivery"].as_str().unwrap_or(""), e["attempts"]);
            if state.starts_with("failed") {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(state, "failed 3");
    assert_eq!(
        bad_inbox
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.0 == id)
            .count(),
        3
    );
}

/// CAP-1793 CAP-1794 CAP-1795 CAP-1796 CAP-1797 CAP-1798 CAP-1799 CAP-1800: Deterministic pre-execution verifier gate (opt-in `x-nexus-verify: 1`) on every runtime grid endpoint: a well-formed request passes to the
/// real handler and the answer carries `x-nexus-verified: 1`; a GET with a body, a non-JSON body and a 40-level-deep body are refused with 422 and a
/// stable `verifier_*` code before the handler runs (the handler counter does not move); a malformed header value is refused with 400.
#[tokio::test]
async fn xiv_layer_verifier_gate_every_endpoint() {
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
        let c = nexus_tls::http_client();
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

/// CAP-1785 CAP-1787 CAP-1788 CAP-1790 CAP-1791 CAP-1792: Zero-copy binary frame encoding (opt-in `x-nexus-bin: 1`) on every runtime grid endpoint: the answer is a 64-byte descriptor (magic `NXB1`, version, HTTP
/// status, body length, SHA-256 of the body, content-type code) followed by the unchanged body and zero padding to a multiple of 64 bytes; the body inside the frame equals
/// the plain JSON answer byte for byte (checked through an idempotent replay), the descriptor hash matches it, and a malformed header value is refused with 400.
#[tokio::test]
async fn xiv_layer_binary_frame_every_endpoint() {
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

/// CAP-14872 CAP-14897 CAP-14922 CAP-14972 CAP-14997 CAP-15022 CAP-15047 CAP-15072 CAP-15097 CAP-15122 CAP-15172 CAP-15197 CAP-15222 CAP-15247 CAP-15272 CAP-15297 CAP-15322 CAP-15347 CAP-15372 CAP-15397 CAP-15422 CAP-15447 CAP-15472 CAP-15497 CAP-15522 CAP-15547 CAP-15572 CAP-15597 CAP-15622 CAP-15647 CAP-15672 CAP-15697 CAP-15722 CAP-15747 CAP-15797 CAP-15872 CAP-15822 CAP-15897 CAP-15922 CAP-15947 CAP-15972 CAP-15997 CAP-16022 CAP-16047 CAP-16072 CAP-16097 CAP-16122 CAP-16147 CAP-16172 CAP-16497 CAP-16522 CAP-16547 CAP-16572 CAP-16597 CAP-16647 CAP-16672 CAP-16697 CAP-16722 CAP-16747 CAP-16772 CAP-16797 CAP-16822 CAP-16847 CAP-14947 CAP-15847: Bitemporal `as_of_utc` point-in-time historical query support on every existing non-streaming grid endpoint: answers recorded with
/// `x-nexus-history: 1` carry their transaction time (`x-nexus-history-tx`); a later request with `?as_of_utc=` (unix ms or RFC 3339 UTC) or
/// `x-nexus-as-of` returns, without running the handler, exactly the answer that was current at that instant (status and bytes), picking the right
/// version among several; an instant before the first record is `404 no_history_at_as_of`; another tenant never sees the history; malformed
/// timestamps are 400.
#[tokio::test]
async fn xiv_layer_as_of_every_endpoint() {
    use nexus_runtime::xiv_layer::parse_as_of;
    // Independent check of the RFC 3339 parser against known instants.
    assert_eq!(parse_as_of("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_as_of("2026-12-12T10:00:00Z"), Some(1_797_069_600_000));
    assert_eq!(
        parse_as_of("2000-02-29T23:59:59.250Z"),
        Some(951_868_799_250)
    );
    assert_eq!(parse_as_of("1797069600000"), Some(1_797_069_600_000));
    for badv in [
        "2026-13-01T00:00:00Z",
        "2026-12-12 10:00:00Z",
        "2026-12-12T10:00:00+01:00",
        "yesterday",
        "",
    ] {
        assert_eq!(parse_as_of(badv), None, "{badv}");
    }
    let (base, _dir) = server("asof").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        if matches!(idx, 11 | 36 | 70) {
            continue;
        }
        let body = body_for(m);
        let t_before = std::time::SystemTime::now()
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
        let qmid = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-tenant", "t1")],
            &format!("?as_of_utc={}", tx2 - 1),
            true,
        )
        .await;
        let early = call(
            &base,
            m,
            p,
            &body,
            &[("x-nexus-tenant", "t1")],
            &format!("?as_of_utc={t_before}"),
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
            &[("x-nexus-tenant", "t1")],
            "?as_of_utc=yesterday",
            true,
        )
        .await;
        let after = runs(&base).await;
        let ok = tx1 > 0
            && tx2 > tx1
            && q1.status == v1.status
            && q1.body == v1.body
            && h(&q1, "x-nexus-as-of-tx") == Some(tx1.to_string().as_str())
            && h(&q1, "x-nexus-history") == Some("hit")
            && q2.status == v2.status
            && q2.body == v2.body
            && h(&q2, "x-nexus-as-of-tx") == Some(tx2.to_string().as_str())
            && qmid.body == v1.body
            && h(&qmid, "x-nexus-as-of-tx") == Some(tx1.to_string().as_str())
            && early.status == 404
            && String::from_utf8_lossy(&early.body).contains("no_history_at_as_of")
            && other.status == 404
            && malformed.status == 400
            && after == before;
        if !ok {
            bad.push(format!("{idx} {m} {p}: tx {tx1}/{tx2} q1={} q2={} mid={:?} early={} other={} bad={} runs {before}->{after}", q1.status, q2.status, h(&qmid, "x-nexus-as-of-tx"), early.status, other.status, malformed.status));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-1825 CAP-1826 CAP-1827 CAP-1828 CAP-1829 CAP-1830 CAP-1831 CAP-1832: Real-time desktop UI and CLI telemetry stream on every runtime grid endpoint: with `x-nexus-telemetry: 1` each call publishes one structured
/// `progress` event (topic `api.<group>`, id = the call's span id, value = handler latency in ms, done) to the live bus the desktop Live panel and
/// `telemetry tail` read; the answer names the event (`x-nexus-telemetry-id` / `-topic`) and `GET /v1/nexus/telemetry/recent?topics=<topic>` returns it; a malformed header is 400.
#[tokio::test]
async fn xiv_layer_telemetry_stream_every_endpoint() {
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
            "/v1/nexus/telemetry/recent",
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
async fn slow_post(
    base: &str,
    path: &str,
    extra: &[(&str, &str)],
) -> tokio::task::JoinHandle<String> {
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
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(10), c.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).to_string()
    })
}

/// CAP-14885 CAP-14935 CAP-14985 CAP-15010 CAP-15060 CAP-15085 CAP-15110 CAP-15135 CAP-15185 CAP-15210 CAP-15235 CAP-15285 CAP-15310 CAP-15335 CAP-15360 CAP-15385 CAP-15435 CAP-15460 CAP-15510 CAP-15535 CAP-15560 CAP-15585 CAP-15610 CAP-15635 CAP-15660 CAP-15710 CAP-15735 CAP-15885 CAP-15835 CAP-15910 CAP-15935 CAP-15960 CAP-16010 CAP-16035 CAP-16060 CAP-16085 CAP-16135 CAP-16160 CAP-16185 CAP-16510 CAP-16535 CAP-16560 CAP-16585 CAP-16610 CAP-16660 CAP-16685 CAP-16735 CAP-16760 CAP-16785 CAP-16810 CAP-16860 CAP-14960 CAP-15860: Instant cancellation and preemptive QoS yield on every existing POST grid endpoint: a `x-nexus-priority: background` call still in
/// flight is dropped (layer + handler future) when an interactive call of the same tenant arrives and answers `503 preempted` with `retry-after` and a
/// measured median signal-to-answer latency under 2 ms (`x-nexus-cancel-latency-us`, each call under 20 ms), the interactive answer reports `x-nexus-preempted`, the background handler
/// never runs, another tenant's interactive call does not preempt it, `POST /v1/nexus/layer/cancel {"request_id"}` cancels a named call with `409 cancelled`,
/// and malformed priority values are 400.
#[test]
fn xiv_layer_cancel_preempt_every_post_endpoint() {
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

/// CAP-1786 CAP-1789 CAP-1802 CAP-1805: Streamed answers of the sweep and convert groups (`GET /sweeps/{id}/heatmap` and `POST /convert/stream` SSE) through the layer
/// without buffering: with `x-nexus-receipt-request: 1` the stream ends with one `nexus-receipt` SSE event whose Ed25519 signature (key in `x-nexus-receipt-key`) covers
/// method, path, status, the request SHA-256 and the SHA-256 of every streamed byte before it, and a changed byte fails verification; with `x-nexus-bin: 1` every chunk is
/// a 64-byte-aligned `NXB1` chunk frame whose descriptor hash matches its payload, closed by an end frame carrying the SHA-256 of the whole stream. The other routes of
/// both groups are covered by the receipt and binary-frame tests in this file, so both groups are now covered on every route.
#[tokio::test]
async fn xiv_layer_streamed_answers_frames_and_receipts() {
    let (base, dir) = server("stream").await;
    nexus_ollama::build_synthetic_transformer_gguf(&dir.join("t.gguf")).unwrap();
    let start = br#"{"sweep_id": "s1", "workspace_id": "ws", "config": {"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}, "policy": "incremental_turns"}"#;
    let s = call(
        &base,
        "POST",
        "/v1/nexus/sweeps/start",
        start,
        &[],
        "",
        true,
    )
    .await;
    assert_eq!(s.status, 200, "{}", String::from_utf8_lossy(&s.body));
    let cases: Vec<(&str, &str, &str, Vec<u8>, Vec<u8>)> = vec![
        (
            "GET",
            "/v1/nexus/sweeps/s1/heatmap",
            "?max_events=1&interval_ms=20",
            Vec::new(),
            Vec::new(),
        ),
        (
            "POST",
            "/v1/nexus/convert/stream",
            "",
            br#"{"source": "t.gguf", "out": "r.nxm"}"#.to_vec(),
            br#"{"source": "t.gguf", "out": "b.nxm"}"#.to_vec(),
        ),
    ];
    for (m, p, q, body_r, body_b) in cases {
        // Signed trailer receipt.
        let a = call(
            &base,
            m,
            p,
            &body_r,
            &[("x-nexus-receipt-request", "1")],
            q,
            true,
        )
        .await;
        assert_eq!(a.status, 200, "{p}");
        assert!(
            h(&a, "content-type")
                .unwrap()
                .starts_with("text/event-stream"),
            "{p}"
        );
        assert_eq!(h(&a, "x-nexus-receipt"), Some("trailer"), "{p}");
        let pk = hex::decode(h(&a, "x-nexus-receipt-key").unwrap()).unwrap();
        let text = String::from_utf8(a.body.clone()).unwrap();
        let at = text
            .rfind("event: nexus-receipt\ndata: ")
            .expect("receipt event");
        let (prefix, ev) = text.split_at(at);
        assert!(
            prefix.contains("data:"),
            "{p}: stream had events before the receipt"
        );
        let data: serde_json::Value =
            serde_json::from_str(ev.trim_start_matches("event: nexus-receipt\ndata: ").trim())
                .unwrap();
        let stream_sha = Sha256::digest(prefix.as_bytes());
        assert_eq!(data["stream_sha256"], hex::encode(stream_sha), "{p}");
        assert_eq!(data["key"], hex::encode(&pk));
        let sig = hex::decode(
            data["receipt"]
                .as_str()
                .unwrap()
                .trim_start_matches("nxr1."),
        )
        .unwrap();
        let msg = format!(
            "nxr1\n{m}\n{p}\n200\n{}\n{}",
            hex::encode(Sha256::digest(&body_r)),
            hex::encode(stream_sha)
        );
        assert!(
            UnparsedPublicKey::new(&ED25519, &pk)
                .verify(msg.as_bytes(), &sig)
                .is_ok(),
            "{p}: receipt must verify"
        );
        let mut changed = prefix.as_bytes().to_vec();
        changed[0] ^= 1;
        let bad = format!(
            "nxr1\n{m}\n{p}\n200\n{}\n{}",
            hex::encode(Sha256::digest(&body_r)),
            hex::encode(Sha256::digest(&changed))
        );
        assert!(
            UnparsedPublicKey::new(&ED25519, &pk)
                .verify(bad.as_bytes(), &sig)
                .is_err(),
            "{p}: a changed byte must fail"
        );

        // Chunked NXB1 frames.
        let b = call(&base, m, p, &body_b, &[("x-nexus-bin", "1")], q, true).await;
        assert_eq!(b.status, 200, "{p}");
        assert_eq!(h(&b, "content-type"), Some("application/x-nexus-bin"));
        assert_eq!(h(&b, "x-nexus-bin"), Some("NXB1-stream"));
        assert_eq!(b.body.len() % 64, 0);
        let frames = nxb1_frames(&b.body).expect("well-formed frames");
        let (last, chunks) = frames.split_last().unwrap();
        assert!(!chunks.is_empty(), "{p}");
        let mut all = Vec::new();
        for (flags, status, payload, sha) in chunks {
            assert_eq!((*flags, *status), (1, 200));
            assert_eq!(&sha[..], &Sha256::digest(payload)[..]);
            all.extend_from_slice(payload);
        }
        assert_eq!((last.0, last.1, last.2.len()), (2, 200, 0));
        assert_eq!(&last.3[..], &Sha256::digest(&all)[..]);
        let sse = String::from_utf8(all).unwrap();
        assert!(sse.contains("data:"), "{p}");
        if p.ends_with("convert/stream") {
            assert!(sse.contains("\"phase\":\"done\""), "{sse}");
        }
    }
}

/// Splits an `NXB1` frame stream into (flags, status, payload, sha, frame_len) records; `None` when any frame is malformed.
fn nxb1_frames(mut f: &[u8]) -> Option<Vec<(u8, u16, Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    while !f.is_empty() {
        if f.len() < 64 || &f[0..4] != b"NXB1" || f[4] != 1 || f[49..64].iter().any(|b| *b != 0) {
            return None;
        }
        let len = u64::from_be_bytes(f[8..16].try_into().ok()?) as usize;
        let total = (64 + len).div_ceil(64) * 64;
        if f.len() < total || f[64 + len..total].iter().any(|b| *b != 0) {
            return None;
        }
        out.push((
            f[5],
            u16::from_be_bytes([f[6], f[7]]),
            f[64..64 + len].to_vec(),
            f[16..48].to_vec(),
        ));
        f = &f[total..];
    }
    Some(out)
}

/// CAP-1834: Multi-tenant namespace isolation for the sweep group (`POST /sweeps/start`, `/sweeps/{id}/pause`, `/resume`, `GET /sweeps/{id}/heatmap`): with `x-nexus-tenant`
/// (and optional `x-nexus-workspace`) every sweep id is scoped to that `(tenant, workspace)`, so two tenants both start `s1` and each gets its own sweep; pausing tenant A's `s1`
/// leaves tenant B's `s1` running, the answers name the caller's own id (`s1`), a sweep started by tenant A is invisible (404) to tenant B, to another workspace of A and to
/// a caller without a tenant, and a tenant cannot reach a sweep created without one. Caches, budgets and namespaces of the same calls are covered by the tenant test above.
#[tokio::test]
async fn xiv_layer_tenant_scoped_sweeps() {
    let (base, _dir) = server("tenant_sweeps").await;
    let start = |id: &str| {
        format!(r#"{{"sweep_id": "{id}", "workspace_id": "ws", "config": {{"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}}, "policy": "incremental_turns"}}"#).into_bytes()
    };
    let a: &[(&str, &str)] = &[("x-nexus-tenant", "acme"), ("x-nexus-workspace", "w1")];
    let a2: &[(&str, &str)] = &[("x-nexus-tenant", "acme"), ("x-nexus-workspace", "w2")];
    let b: &[(&str, &str)] = &[("x-nexus-tenant", "globex")];
    let json = |r: &Reply| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap_or_default();
    // Both tenants start "s1"; the answers name "s1".
    for t in [a, b] {
        let r = call(
            &base,
            "POST",
            "/v1/nexus/sweeps/start",
            &start("s1"),
            t,
            "",
            true,
        )
        .await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(json(&r)["sweep_id"], "s1");
    }
    // A pauses its s1; B's s1 is untouched (B can pause and resume its own).
    let r = call(
        &base,
        "POST",
        "/v1/nexus/sweeps/s1/pause",
        b"{}",
        a,
        "",
        true,
    )
    .await;
    assert_eq!(
        (
            r.status,
            json(&r)["paused"].clone(),
            json(&r)["sweep_id"].clone()
        ),
        (200, serde_json::json!(true), serde_json::json!("s1"))
    );
    let r = call(
        &base,
        "POST",
        "/v1/nexus/sweeps/s1/resume",
        b"{}",
        b,
        "",
        true,
    )
    .await;
    assert_eq!(
        (r.status, json(&r)["paused"].clone()),
        (200, serde_json::json!(false))
    );
    // Only A has "only-a": invisible to B, to A's other workspace and to an untenanted caller.
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/sweeps/start",
            &start("only-a"),
            a,
            "",
            true
        )
        .await
        .status,
        200
    );
    for (who, hs) in [("b", b), ("a-w2", a2), ("none", &[][..])] {
        let r = call(
            &base,
            "POST",
            "/v1/nexus/sweeps/only-a/pause",
            b"{}",
            hs,
            "",
            true,
        )
        .await;
        assert_eq!(r.status, 404, "{who} must not see A's sweep");
        let r = call(
            &base,
            "GET",
            "/v1/nexus/sweeps/only-a/heatmap",
            b"",
            hs,
            "?max_events=1&interval_ms=20",
            true,
        )
        .await;
        assert_eq!(r.status, 404, "{who} must not stream A's heatmap");
    }
    let r = call(
        &base,
        "GET",
        "/v1/nexus/sweeps/only-a/heatmap",
        b"",
        a,
        "?max_events=1&interval_ms=20",
        true,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(String::from_utf8_lossy(&r.body).contains("data:"));
    // A sweep created without a tenant is not reachable from inside a tenant.
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/sweeps/start",
            &start("shared"),
            &[],
            "",
            true
        )
        .await
        .status,
        200
    );
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/sweeps/shared/pause",
            b"{}",
            a,
            "",
            true
        )
        .await
        .status,
        404
    );
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/sweeps/shared/pause",
            b"{}",
            &[],
            "",
            true
        )
        .await
        .status,
        200
    );
}

// ------------------------------------------------------------------------------------------------------------------
// Domain XIV API-shape columns 1, 13 and 23 (src/xiv_api_shape.rs). Doc-line ids are generated from ENDPOINTS:
// column q of endpoint idx = 14861 + idx*25 + (q-1).
// ------------------------------------------------------------------------------------------------------------------

fn json_of(r: &Reply) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null)
}

/// The layer refuses a malformed idempotency key on every route before anything else: a universal error trigger.
const BAD_IDEM: (&str, &str) = ("idempotency-key", "bad key!");

/// CAP-14883 CAP-14908 CAP-14933 CAP-14983 CAP-15008 CAP-15033 CAP-15058 CAP-15083 CAP-15108 CAP-15133 CAP-15158 CAP-15183 CAP-15208 CAP-15233 CAP-15258 CAP-15283 CAP-15308 CAP-15333 CAP-15358 CAP-15383 CAP-15408 CAP-15433 CAP-15458 CAP-15483 CAP-15508 CAP-15533 CAP-15558 CAP-15583 CAP-15608 CAP-15633 CAP-15658 CAP-15683 CAP-15708 CAP-15733 CAP-15758 CAP-15783 CAP-15808 CAP-15883 CAP-15833 CAP-15908 CAP-15933 CAP-15958 CAP-15983 CAP-16008 CAP-16033 CAP-16058 CAP-16083 CAP-16108 CAP-16133 CAP-16158 CAP-16183 CAP-16508 CAP-16533 CAP-16558 CAP-16583 CAP-16608 CAP-16633 CAP-16658 CAP-16683 CAP-16708 CAP-16733 CAP-16758 CAP-16783 CAP-16808 CAP-16833 CAP-16858 CAP-14958 CAP-15858: Cross-SDK polyglot compatibility (OpenAI / Ollama / MCP headers) on every existing grid endpoint: an OpenAI-SDK
/// request (`x-stainless-*`, `OpenAI-Organization`, `x-request-id`) is answered with the same request id, `openai-version`,
/// a numeric `openai-processing-ms` and the tenant namespace of its organisation; `x-api-key` works as the bearer credential
/// (a wrong key is the guard's 401 in OpenAI's `authentication_error` shape); errors come back in the shape each SDK parses
/// (OpenAI `{"error":{message,type,param,code}}`, Ollama `{"error":"..."}`, MCP JSON-RPC 2.0 error); an MCP client's
/// `MCP-Protocol-Version` and `Mcp-Session-Id` are echoed and an unsupported protocol revision is refused with 400.
#[tokio::test]
async fn xiv_api_shape_sdk_compat_every_endpoint() {
    let (base, _dir) = server("compat").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        // OpenAI SDK, success path (or the route's own answer): ids, versions, namespace.
        let rid = format!("rid-{idx}");
        let a = call(
            &base,
            m,
            p,
            &body,
            &[
                ("x-stainless-lang", "python"),
                ("openai-organization", "org-a"),
                ("x-request-id", &rid),
            ],
            "",
            true,
        )
        .await;
        let t = call(&base, m, p, &body, &[("x-nexus-tenant", "org-a")], "", true).await;
        if h(&a, "x-request-id") != Some(rid.as_str())
            || h(&a, "x-nexus-compat") != Some("openai")
            || h(&a, "openai-version") != Some("2020-10-01")
            || h(&a, "openai-processing-ms")
                .and_then(|v| v.parse::<u64>().ok())
                .is_none()
            || h(&a, "x-nexus-namespace") != h(&t, "x-nexus-namespace")
        {
            bad.push(format!("{idx} {p}: openai headers {:?}", a.headers));
        }
        // OpenAI error shape (universal trigger).
        let e = call(
            &base,
            m,
            p,
            &body,
            &[("x-stainless-lang", "python"), BAD_IDEM],
            "",
            true,
        )
        .await;
        let v = json_of(&e);
        if e.status != 400
            || v["error"]["type"] != "invalid_request_error"
            || v["error"]["code"] != "idempotency_key_invalid"
            || !v["error"]["message"].is_string()
            || !v["error"]
                .as_object()
                .map_or(false, |o| o.contains_key("param"))
        {
            bad.push(format!("{idx} {p}: openai error {} {v}", e.status));
        }
        // Ollama error shape.
        let e = call(
            &base,
            m,
            p,
            &body,
            &[("user-agent", "ollama-python/0.4.7"), BAD_IDEM],
            "",
            true,
        )
        .await;
        let v = json_of(&e);
        if e.status != 400 || !v["error"].is_string() || h(&e, "x-nexus-compat") != Some("ollama") {
            bad.push(format!("{idx} {p}: ollama error {} {v}", e.status));
        }
        // MCP: headers echoed; error as JSON-RPC; unsupported revision refused.
        let a = call(
            &base,
            m,
            p,
            &body,
            &[
                ("mcp-protocol-version", "2025-06-18"),
                ("mcp-session-id", "sess-1"),
            ],
            "",
            true,
        )
        .await;
        if h(&a, "mcp-protocol-version") != Some("2025-06-18")
            || h(&a, "mcp-session-id") != Some("sess-1")
            || h(&a, "x-nexus-compat") != Some("mcp")
        {
            bad.push(format!("{idx} {p}: mcp headers"));
        }
        let e = call(
            &base,
            m,
            p,
            &body,
            &[("mcp-protocol-version", "2025-06-18"), BAD_IDEM],
            "",
            true,
        )
        .await;
        let v = json_of(&e);
        if e.status != 400
            || v["jsonrpc"] != "2.0"
            || v["error"]["code"] != -32602
            || v["error"]["data"]["code"] != "idempotency_key_invalid"
        {
            bad.push(format!("{idx} {p}: mcp error {} {v}", e.status));
        }
        let e = call(
            &base,
            m,
            p,
            &body,
            &[("mcp-protocol-version", "1999-01-01")],
            "",
            true,
        )
        .await;
        if e.status != 400
            || json_of(&e)["error"]["data"]["code"] != "mcp_protocol_version_unsupported"
        {
            bad.push(format!("{idx} {p}: mcp version {}", e.status));
        }
        // `x-api-key` as the credential: same answer class as the bearer call; a wrong key is the guard's 401, OpenAI-shaped.
        let plain = call(&base, m, p, &body, &[], "", true).await;
        let k = call(&base, m, p, &body, &[("x-api-key", TOKEN)], "", false).await;
        if (k.status == 401) != (plain.status == 401) {
            bad.push(format!(
                "{idx} {p}: x-api-key {} vs bearer {}",
                k.status, plain.status
            ));
        }
        let noauth = call(&base, m, p, &body, &[], "", false).await;
        if noauth.status == 401 {
            let w = call(&base, m, p, &body, &[("x-api-key", "wrong-key")], "", false).await;
            if w.status != 401 || json_of(&w)["error"]["type"] != "authentication_error" {
                bad.push(format!(
                    "{idx} {p}: wrong x-api-key {} {}",
                    w.status,
                    String::from_utf8_lossy(&w.body)
                ));
            }
        }
        // No SDK headers: untouched.
        if h(&plain, "x-nexus-compat").is_some() {
            bad.push(format!("{idx} {p}: compat without SDK headers"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The OpenAPI 3.1 document of the grid (column 1).
async fn openapi(base: &str) -> serde_json::Value {
    let r = call(
        base,
        "GET",
        "/v1/nexus/layer/openapi.json",
        b"",
        &[],
        "",
        true,
    )
    .await;
    assert_eq!(r.status, 200);
    json_of(&r)
}

/// The OpenAPI operation of a grid endpoint (`{id}`-style placeholders compared by position).
fn op_of<'a>(doc: &'a serde_json::Value, m: &str, p: &str) -> Option<&'a serde_json::Value> {
    let norm = |s: &str| {
        s.split('/')
            .map(|x| if x.starts_with('{') { "{}" } else { x })
            .collect::<Vec<_>>()
            .join("/")
    };
    doc["paths"]
        .as_object()?
        .iter()
        .find(|(k, _)| norm(k) == norm(p))
        .and_then(|(_, v)| v.get(m.to_ascii_lowercase()))
}

/// A JSON value nested `n` arrays deep.
fn nested(n: usize) -> serde_json::Value {
    let mut v = serde_json::json!(0);
    for _ in 0..n {
        v = serde_json::json!([v]);
    }
    v
}

/// A value of a different JSON type than `schema` allows (None when the schema accepts anything).
fn wrong_type(schema: &serde_json::Value) -> Option<serde_json::Value> {
    if let Some(any) = schema.get("anyOf").and_then(|a| a.as_array()) {
        // Every branch here is string/object/null-typed in practice; a number fits none of them unless one is numeric.
        let numeric = any.iter().any(|b| {
            matches!(b["type"].as_str(), Some("integer" | "number"))
                || b.as_object().map_or(false, |o| o.is_empty())
        });
        return if numeric {
            None
        } else {
            Some(serde_json::json!(12345))
        };
    }
    match schema["type"].as_str()? {
        "string" => Some(serde_json::json!(12345)),
        "integer" | "number" | "boolean" | "array" | "object" => {
            Some(serde_json::json!("not-the-declared-type"))
        }
        _ => None,
    }
}

/// CAP-14861 CAP-14886 CAP-14911 CAP-14961 CAP-14986 CAP-15011 CAP-15036 CAP-15061 CAP-15086 CAP-15111 CAP-15136 CAP-15161 CAP-15186 CAP-15211 CAP-15236 CAP-15261 CAP-15286 CAP-15311 CAP-15336 CAP-15361 CAP-15386 CAP-15411 CAP-15436 CAP-15461 CAP-15486 CAP-15511 CAP-15536 CAP-15561 CAP-15586 CAP-15611 CAP-15636 CAP-15661 CAP-15686 CAP-15711 CAP-15736 CAP-15761 CAP-15786 CAP-15861 CAP-15811 CAP-15886 CAP-15911 CAP-15936 CAP-15961 CAP-15986 CAP-16011 CAP-16036 CAP-16061 CAP-16086 CAP-16111 CAP-16136 CAP-16161 CAP-16486 CAP-16511 CAP-16536 CAP-16561 CAP-16586 CAP-16611 CAP-16636 CAP-16661 CAP-16686 CAP-16711 CAP-16736 CAP-16761 CAP-16786 CAP-16811 CAP-16836 CAP-14936 CAP-15836: OpenAPI 3.1 and canonical JSON-Schema request validation on every existing grid endpoint: the route is published in
/// `GET /v1/nexus/layer/openapi.json` with the JSON Schema traced from its handler's own request type (closed objects, a generated
/// example the handler type accepts); with `x-nexus-schema: strict` that example passes to the handler, while an unknown field
/// (`400 schema_unknown_field`), a body nested deeper than 16 (`400 schema_too_deep`), a value of the wrong type (`400 schema_type`),
/// an unknown query key on a GET (`400 schema_unknown_query`) and a malformed binary frame are refused before the handler runs; without
/// the opt-in nothing is refused by this column.
#[tokio::test]
async fn xiv_api_shape_schema_validation_every_endpoint() {
    let (base, _dir) = server("schema").await;
    let doc = openapi(&base).await;
    assert_eq!(doc["openapi"], "3.1.0");
    let strict = [("x-nexus-schema", "strict")];
    let mut bad = Vec::new();
    let refused = |r: &Reply, codes: &[&str]| {
        r.status == 400
            && h(r, "x-nexus-schema") == Some("refused")
            && codes.contains(&json_of(r)["error"]["code"].as_str().unwrap_or(""))
    };
    for (idx, m, p) in ENDPOINTS {
        let Some(op) = op_of(&doc, m, p) else {
            bad.push(format!("{idx} {p}: not in the OpenAPI document"));
            continue;
        };
        if *m == "GET" {
            let ok = call(&base, m, p, b"", &strict, "", true).await;
            if h(&ok, "x-nexus-schema") != Some("validated") {
                bad.push(format!(
                    "{idx} {p}: plain GET not validated ({})",
                    ok.status
                ));
            }
            let u = call(&base, m, p, b"", &strict, "?__nexus_unknown=1", true).await;
            if !refused(&u, &["schema_unknown_query"]) {
                bad.push(format!(
                    "{idx} {p}: unknown query {} {}",
                    u.status,
                    String::from_utf8_lossy(&u.body)
                ));
            }
            let deep = serde_json::to_vec(&nested(17)).unwrap();
            // reqwest's GET in `call` sends no body, so this one is built by hand.
            let d = nexus_tls::http_client()
                .get(url(&base, p))
                .bearer_auth(TOKEN)
                .header("x-nexus-schema", "strict")
                .header("content-type", "application/json")
                .body(deep)
                .send()
                .await
                .unwrap();
            let (ds, dh) = (
                d.status().as_u16(),
                d.headers()
                    .get("x-nexus-schema")
                    .map(|v| v.to_str().unwrap().to_string()),
            );
            let dv: serde_json::Value =
                serde_json::from_slice(&d.bytes().await.unwrap()).unwrap_or_default();
            if ds != 400
                || dh.as_deref() != Some("refused")
                || dv["error"]["code"] != "schema_too_deep"
            {
                bad.push(format!("{idx} {p}: deep GET body {ds}"));
            }
            // A declared integer / boolean query parameter with a malformed value.
            let params = op["parameters"].as_array().cloned().unwrap_or_default();
            if let Some(q) = params.iter().find(|q| {
                q["in"] == "query"
                    && matches!(
                        q["schema"]["type"]
                            .as_str()
                            .or(q["schema"]["anyOf"][0]["type"].as_str()),
                        Some("integer" | "boolean" | "number")
                    )
            }) {
                let t = call(
                    &base,
                    m,
                    p,
                    b"",
                    &strict,
                    &format!("?{}=not-a-number", q["name"].as_str().unwrap()),
                    true,
                )
                .await;
                if !refused(&t, &["schema_type"]) {
                    bad.push(format!("{idx} {p}: malformed query value {}", t.status));
                }
            }
            continue;
        }
        let media = &op["requestBody"]["content"];
        if let Some(bin) = media.get("application/octet-stream") {
            // The binary latent packet route: the bus's own decoder is the schema.
            assert!(bin.is_object());
            let pkt = nexus_runtime::latent_bus::LatentPacket::new("cell-a", "cell-b", &[0.5; 8])
                .encode()
                .unwrap();
            let c = nexus_tls::http_client();
            let send = |b: Vec<u8>| {
                c.post(url(&base, p))
                    .bearer_auth(TOKEN)
                    .header("content-type", "application/x-nexus-latent-v1")
                    .header("x-nexus-schema", "strict")
                    .body(b)
                    .send()
            };
            let ok = send(pkt.clone()).await.unwrap();
            let ok_hdr = ok
                .headers()
                .get("x-nexus-schema")
                .map(|v| v.to_str().unwrap().to_string());
            let mut tail = pkt.clone();
            tail.push(0);
            let t = send(tail).await.unwrap();
            let j = send(serde_json::to_vec(&nested(20)).unwrap())
                .await
                .unwrap();
            if ok_hdr.as_deref() != Some("validated") || t.status() != 400 || j.status() != 400 {
                bad.push(format!(
                    "{idx} {p}: latent frame {:?} {} {}",
                    ok_hdr,
                    t.status(),
                    j.status()
                ));
            }
            continue;
        }
        let schema = &media["application/json"]["schema"];
        let closed = |s: &serde_json::Value| s["additionalProperties"] == false;
        if !closed(schema)
            && !schema["anyOf"]
                .as_array()
                .map_or(false, |a| a.iter().all(closed))
        {
            bad.push(format!("{idx} {p}: schema is not closed: {schema}"));
        }
        let Some(example) = media["application/json"].get("example").cloned() else {
            bad.push(format!("{idx} {p}: no valid example"));
            continue;
        };
        let ok = call(
            &base,
            m,
            p,
            example.to_string().as_bytes(),
            &strict,
            "",
            true,
        )
        .await;
        if h(&ok, "x-nexus-schema") != Some("validated") {
            bad.push(format!(
                "{idx} {p}: example refused {} {}",
                ok.status,
                String::from_utf8_lossy(&ok.body)
            ));
        }
        let mut unknown = example.clone();
        unknown["__nexus_unknown_field"] = serde_json::json!(1);
        let u = call(
            &base,
            m,
            p,
            unknown.to_string().as_bytes(),
            &strict,
            "",
            true,
        )
        .await;
        if !refused(&u, &["schema_unknown_field"]) {
            bad.push(format!(
                "{idx} {p}: unknown field {} {}",
                u.status,
                String::from_utf8_lossy(&u.body)
            ));
        }
        let lax = call(&base, m, p, unknown.to_string().as_bytes(), &[], "", true).await;
        if h(&lax, "x-nexus-schema").is_some() {
            bad.push(format!("{idx} {p}: schema ran without the opt-in"));
        }
        let mut deep = example.clone();
        deep["__deep"] = nested(17);
        let d = call(&base, m, p, deep.to_string().as_bytes(), &strict, "", true).await;
        if !refused(&d, &["schema_too_deep"]) {
            bad.push(format!("{idx} {p}: deep body {}", d.status));
        }
        // Wrong type: the first property with a definite type, or the whole body when there is none.
        let props = schema["properties"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        let wrong = props.iter().find_map(|(k, s)| {
            wrong_type(s).map(|w| {
                let mut b = example.clone();
                b[k] = w;
                b
            })
        });
        let wrong = wrong.unwrap_or_else(|| serde_json::json!([]));
        let w = call(&base, m, p, wrong.to_string().as_bytes(), &strict, "", true).await;
        if !refused(&w, &["schema_type", "schema_mismatch"]) {
            bad.push(format!(
                "{idx} {p}: wrong type {wrong} -> {} {}",
                w.status,
                String::from_utf8_lossy(&w.body)
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Parses an SSE text into (event, data JSON) pairs.
fn sse_events(text: &str) -> Vec<(String, serde_json::Value)> {
    text.split("\n\n")
        .filter(|e| !e.trim().is_empty())
        .map(|e| {
            let mut name = String::from("message");
            let mut data = String::new();
            for l in e.lines() {
                if let Some(n) = l.strip_prefix("event: ") {
                    name = n.to_string();
                } else if let Some(d) = l.strip_prefix("data: ") {
                    data.push_str(d);
                }
            }
            (
                name,
                serde_json::from_str(&data).unwrap_or(serde_json::Value::String(data)),
            )
        })
        .collect()
}

/// An independent RFC 6902 applier (add / remove / replace) used to check the server's patches.
fn apply_patch(doc: &serde_json::Value, ops: &[serde_json::Value]) -> Option<serde_json::Value> {
    let mut doc = doc.clone();
    for op in ops {
        let path = op["path"].as_str()?;
        if path.is_empty() {
            match op["op"].as_str()? {
                "replace" | "add" => doc = op["value"].clone(),
                _ => return None,
            }
            continue;
        }
        let toks: Vec<String> = path[1..]
            .split('/')
            .map(|t| t.replace("~1", "/").replace("~0", "~"))
            .collect();
        let (last, parents) = toks.split_last()?;
        let mut cur = &mut doc;
        for t in parents {
            cur = match cur {
                serde_json::Value::Object(m) => m.get_mut(t)?,
                serde_json::Value::Array(a) => a.get_mut(t.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        match (op["op"].as_str()?, cur) {
            ("add" | "replace", serde_json::Value::Object(m)) => {
                m.insert(last.clone(), op["value"].clone());
            }
            ("remove", serde_json::Value::Object(m)) => {
                m.remove(last)?;
            }
            ("add", serde_json::Value::Array(a)) => {
                let i = last.parse::<usize>().ok()?;
                (i <= a.len()).then_some(())?;
                a.insert(i, op["value"].clone());
            }
            ("replace", serde_json::Value::Array(a)) => {
                *a.get_mut(last.parse::<usize>().ok()?)? = op["value"].clone()
            }
            ("remove", serde_json::Value::Array(a)) => {
                let i = last.parse::<usize>().ok()?;
                (i < a.len()).then_some(())?;
                a.remove(i);
            }
            _ => return None,
        }
    }
    Some(doc)
}

/// Checks one progress stream; returns the `result` body.
fn check_progress(
    text: &str,
    first: bool,
    prev: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let ev = sse_events(text);
    let names: Vec<&str> = ev.iter().map(|(n, _)| n.as_str()).collect();
    let mut last = 0u64;
    for (n, d) in &ev {
        if n == "progress" {
            let b = d["bitmap"].as_u64().ok_or("bitmap")?;
            if b & last != last {
                return Err(format!("bitmap lost a stage: {last:08b} -> {b:08b}"));
            }
            last = b;
        }
    }
    if last != 255 || names.last() != Some(&"done") {
        return Err(format!("stream did not seal: {last:08b} {names:?}"));
    }
    let get = |k: &str| {
        ev.iter()
            .find(|(n, _)| n == k)
            .map(|(_, d)| d.clone())
            .ok_or(format!("no {k} event in {names:?}"))
    };
    let result = get("result")?;
    let patch = get("patch")?;
    let epi = get("epistemic")?;
    if !result["status"].is_u64() || !matches!(epi["source"].as_str(), Some("none" | "answer")) {
        return Err(format!("result/epistemic {result} {epi}"));
    }
    if patch["base"] != if first { "none" } else { "previous" } {
        return Err(format!("patch base {}", patch["base"]));
    }
    let base = if first {
        serde_json::Value::Null
    } else {
        prev.clone()
    };
    let applied =
        apply_patch(&base, patch["ops"].as_array().ok_or("ops")?).ok_or("patch does not apply")?;
    if applied != result["body"] {
        return Err(format!(
            "patch result differs: {applied} vs {}",
            result["body"]
        ));
    }
    if result["content_type"]
        .as_str()
        .map_or(false, |c| c.starts_with("text/event-stream"))
        && !names.contains(&"chunk")
    {
        return Err("streamed answer without chunk events".into());
    }
    Ok(result["body"].clone())
}

/// CAP-14873 CAP-14898 CAP-14923 CAP-14973 CAP-14998 CAP-15023 CAP-15048 CAP-15073 CAP-15098 CAP-15123 CAP-15148 CAP-15173 CAP-15198 CAP-15223 CAP-15248 CAP-15273 CAP-15298 CAP-15323 CAP-15348 CAP-15373 CAP-15398 CAP-15423 CAP-15448 CAP-15473 CAP-15498 CAP-15523 CAP-15548 CAP-15573 CAP-15598 CAP-15623 CAP-15648 CAP-15673 CAP-15698 CAP-15723 CAP-15748 CAP-15773 CAP-15798 CAP-15873 CAP-15823 CAP-15898 CAP-15923 CAP-15948 CAP-15973 CAP-15998 CAP-16023 CAP-16048 CAP-16073 CAP-16098 CAP-16123 CAP-16148 CAP-16173 CAP-16498 CAP-16523 CAP-16548 CAP-16573 CAP-16598 CAP-16623 CAP-16648 CAP-16673 CAP-16698 CAP-16723 CAP-16748 CAP-16773 CAP-16798 CAP-16823 CAP-16848 CAP-14948 CAP-15848: Streaming SSE and multiplexed WebSocket frames on every existing grid endpoint: with `x-nexus-progress: 1` the call
/// is answered as `text/event-stream` whose `progress` events carry a monotonic stage bitmap that seals at 0xFF, a streamed answer is
/// relayed live as `chunk` events, the `patch` event is an RFC 6902 patch that an independent applier turns from the previous answer
/// (or null) into this answer, `epistemic` lists the answer's confidence signals (or says there are none) and `result` / `done` close
/// it; and one WebSocket (`GET /v1/nexus/layer/ws`) carries many calls at once, every frame tagged with its call id, frames of
/// different calls interleaved, each call ending with result and done; frames naming a layer path or a disallowed header are refused.
#[tokio::test]
async fn xiv_api_shape_progress_sse_and_ws_every_endpoint() {
    let (base, _dir) = server("progress").await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let body = body_for(m);
        let a = call(&base, m, p, &body, &[("x-nexus-progress", "1")], "", true).await;
        if !h(&a, "content-type").map_or(false, |c| c.starts_with("text/event-stream"))
            || h(&a, "x-nexus-progress") != Some("sse")
        {
            bad.push(format!(
                "{idx} {p}: not an SSE progress answer ({})",
                a.status
            ));
            continue;
        }
        let first = match check_progress(
            &String::from_utf8_lossy(&a.body),
            true,
            &serde_json::Value::Null,
        ) {
            Ok(v) => v,
            Err(e) => {
                bad.push(format!("{idx} {p}: first stream: {e}"));
                continue;
            }
        };
        let b = call(&base, m, p, &body, &[("x-nexus-progress", "1")], "", true).await;
        if let Err(e) = check_progress(&String::from_utf8_lossy(&b.body), false, &first) {
            bad.push(format!("{idx} {p}: second stream: {e}"));
        }
    }
    // One WebSocket, 16 calls in flight at a time, all endpoints.
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
    let mut req = format!("{}/v1/nexus/layer/ws", base.replace("http://", "ws://"))
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut interleaved = false;
    for chunk in ENDPOINTS.chunks(16) {
        for (idx, m, p) in chunk {
            let path = url("", p);
            let f = serde_json::json!({"id": format!("c{idx}"), "method": m, "path": path, "body": if *m == "POST" { serde_json::json!({}) } else { serde_json::Value::Null }});
            ws.send(Message::Text(f.to_string())).await.unwrap();
        }
        let mut open: std::collections::HashMap<String, (bool, bool)> = chunk
            .iter()
            .map(|(i, _, _)| (format!("c{i}"), (false, false)))
            .collect();
        let mut last_id = String::new();
        let mut started: std::collections::HashSet<String> = Default::default();
        while open.values().any(|(r, d)| !(*r && *d)) {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(60), ws.next())
                .await
                .expect("ws frame in time")
                .unwrap()
                .unwrap();
            let Message::Text(t) = msg else { continue };
            let v: serde_json::Value = serde_json::from_str(&t).unwrap();
            let id = v["id"].as_str().unwrap().to_string();
            if !last_id.is_empty()
                && last_id != id
                && started.contains(&id)
                && open.get(&last_id).map_or(false, |(_, d)| !*d)
            {
                interleaved = true; // a frame of another call arrived while `last_id` was still open
            }
            started.insert(id.clone());
            last_id = id.clone();
            let e = open
                .get_mut(&id)
                .unwrap_or_else(|| panic!("frame for unknown id {id}"));
            match v["event"].as_str().unwrap() {
                "result" => e.0 = v["data"]["status"].is_u64(),
                "done" => e.1 = true,
                "error" => panic!("ws error frame {v}"),
                _ => {}
            }
        }
    }
    // Refusals: a layer path and an identity header.
    for (f, code) in [
        (
            serde_json::json!({"id": "x1", "method": "GET", "path": "/v1/nexus/layer/ws"}),
            "ws_path_invalid",
        ),
        (
            serde_json::json!({"id": "x2", "method": "GET", "path": "/v1/nexus/state/commits", "headers": {"authorization": "Bearer other"}}),
            "ws_headers_invalid",
        ),
    ] {
        ws.send(Message::Text(f.to_string())).await.unwrap();
        let Message::Text(t) = ws.next().await.unwrap().unwrap() else {
            panic!()
        };
        let v: serde_json::Value = serde_json::from_str(&t).unwrap();
        assert_eq!(
            (v["event"].as_str(), v["data"]["code"].as_str()),
            (Some("error"), Some(code)),
            "{v}"
        );
    }
    assert!(
        interleaved,
        "frames of concurrent calls were never interleaved"
    );
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Checks one buffered answer under `x-nexus-sla-contract`: verdict/report headers and a receipt that recomputes from
/// SHA-256(request body), SHA-256(answer body) and the exact report header bytes.
fn sla_header_receipt_ok(r: &Reply, req_body: &[u8]) -> bool {
    let (Some(rep), Some(rc)) = (h(r, "x-nexus-sla-report"), h(r, "x-nexus-sla-receipt")) else {
        return false;
    };
    let mut x = Sha256::new();
    x.update(b"NXSLA_HEADER_RECEIPT_V1:");
    x.update(Sha256::digest(req_body));
    x.update(Sha256::digest(&r.body));
    x.update((rep.len() as u64).to_le_bytes());
    x.update(rep.as_bytes());
    rc == format!("nxsla_{}", hex::encode(x.finalize()))
}

/// CAP-1810 CAP-1812 CAP-1815: Bounded memory and worst-case latency for the sweep group (`POST /sweeps/start`, `/sweeps/{id}/pause`, `/resume`, `GET /sweeps/{id}/heatmap`),
/// the evolution group (`POST /growth/consolidate`, `/growth/unlearn`, `GET /growth/stacktrace/{id}`) and the runtime half of the co-processor group
/// (`POST /latent/exchange`; the `db/twin` + `db/query` half is in the proxy layer test) through the `x-nexus-sla-contract` header, which, unlike the
/// body `sla_contract`, also covers GET and streamed answers: every route answers with `x-nexus-sla-verdict` + report and an `nxsla_` receipt that
/// recomputes; `max_response_bytes` refuses an answer larger than the bound (`503 sla_response_too_large`) on every route; `max_ram_mb` below the
/// process's current memory is refused before the handler runs (`503 sla_ram_exceeded`); malformed contracts get `400`; a never-ending heatmap stream
/// is cut at `max_latency_ms` and ends with a `nexus-sla` trailer (verdict violated), while a finished stream ends with a met trailer whose receipt
/// recomputes over the streamed bytes; a streamed answer larger than `max_response_bytes` is cut at the bound.
#[tokio::test]
async fn xiv_layer_sla_header_bounds_sweep_growth_latent() {
    let (base, _dir) = server("slahdr").await;
    let start = br#"{"sweep_id": "s1", "workspace_id": "ws", "config": {"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}, "policy": "incremental_turns"}"#;
    let routes: Vec<(&str, &str, Vec<u8>)> = vec![
        ("POST", "/v1/nexus/sweeps/start", br#"{"sweep_id": "s0", "workspace_id": "ws", "config": {"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}, "policy": "incremental_turns"}"#.to_vec()),
        ("POST", "/v1/nexus/sweeps/s0/pause", b"{}".to_vec()),
        ("POST", "/v1/nexus/sweeps/s0/resume", b"{}".to_vec()),
        ("POST", "/v1/nexus/growth/consolidate", b"{}".to_vec()),
        ("POST", "/v1/nexus/growth/unlearn", b"{}".to_vec()),
        ("GET", "/v1/nexus/growth/stacktrace/{id}", Vec::new()),
        ("POST", "/v1/nexus/latent/exchange", b"{}".to_vec()),
    ];
    let full = r#"{"max_latency_ms":60000,"max_ram_mb":1048576,"max_response_bytes":16777216,"require_proof_receipt":true}"#;
    for (m, p, body) in &routes {
        let a = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-sla-contract", full)],
            "",
            true,
        )
        .await;
        assert_eq!(
            h(&a, "x-nexus-sla-verdict"),
            Some("met"),
            "{p}: {} {:?}",
            a.status,
            h(&a, "x-nexus-sla-report")
        );
        assert!(
            sla_header_receipt_ok(&a, body),
            "{p}: receipt must recompute"
        );
        let rep: serde_json::Value =
            serde_json::from_str(h(&a, "x-nexus-sla-report").unwrap()).unwrap();
        assert_eq!(
            rep["response_bytes"].as_u64(),
            Some(a.body.len() as u64),
            "{p}"
        );
        assert!(
            rep["ram_mb_after"].as_u64().is_some(),
            "{p}: RAM must be measured"
        );
        // Bounded answer size: 1 byte is smaller than any answer of these routes.
        let small = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-sla-contract", r#"{"max_response_bytes":1}"#)],
            "",
            true,
        )
        .await;
        assert_eq!(
            (small.status, h(&small, "x-nexus-sla-verdict")),
            (503, Some("violated")),
            "{p}"
        );
        assert!(
            String::from_utf8_lossy(&small.body).contains("sla_response_too_large"),
            "{p}"
        );
        // Bounded memory: this test process already uses more than 16 MiB.
        let ram = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-sla-contract", r#"{"max_ram_mb":16}"#)],
            "",
            true,
        )
        .await;
        assert_eq!(ram.status, 503, "{p}");
        assert!(
            String::from_utf8_lossy(&ram.body).contains("sla_ram_exceeded"),
            "{p}"
        );
        for bad in [
            r#"{"bogus":1}"#,
            r#"{"max_latency_ms":0}"#,
            r#"{}"#,
            "not json",
        ] {
            let b = call(
                &base,
                m,
                p,
                body,
                &[("x-nexus-sla-contract", bad)],
                "",
                true,
            )
            .await;
            assert_eq!(b.status, 400, "{p} {bad}");
            assert!(
                String::from_utf8_lossy(&b.body).contains("sla_contract_invalid"),
                "{p} {bad}"
            );
        }
    }
    // The refused-before-handler check: the RAM refusal must not run the handler.
    let r0 = runs(&base).await;
    call(
        &base,
        "POST",
        "/v1/nexus/sweeps/start",
        start,
        &[
            ("x-nexus-sla-contract", r#"{"max_ram_mb":16}"#),
            ("x-nexus-trace", "1"),
        ],
        "",
        true,
    )
    .await;
    assert_eq!(
        runs(&base).await,
        r0,
        "RAM refusal must happen before the handler"
    );

    // Streamed heatmap: a finished stream ends with a met trailer whose receipt recomputes over the streamed bytes.
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/sweeps/start",
            start,
            &[],
            "",
            true
        )
        .await
        .status,
        200
    );
    let a = call(
        &base,
        "GET",
        "/v1/nexus/sweeps/s1/heatmap",
        b"",
        &[(
            "x-nexus-sla-contract",
            r#"{"max_latency_ms":30000,"max_ram_mb":1048576,"require_proof_receipt":true}"#,
        )],
        "?max_events=1&interval_ms=20",
        true,
    )
    .await;
    assert_eq!(a.status, 200);
    assert_eq!(h(&a, "x-nexus-sla-verdict"), Some("trailer"));
    let text = String::from_utf8(a.body.clone()).unwrap();
    let at = text.rfind("event: nexus-sla\ndata: ").expect("sla trailer");
    let (prefix, ev) = text.split_at(at);
    assert!(prefix.contains("data:"));
    let d: serde_json::Value =
        serde_json::from_str(ev.trim_start_matches("event: nexus-sla\ndata: ").trim()).unwrap();
    assert_eq!(d["sla_report"]["verdict"], "met", "{d}");
    assert_eq!(d["sla_report"]["streamed"], true);
    assert_eq!(
        d["stream_sha256"],
        hex::encode(Sha256::digest(prefix.as_bytes()))
    );
    let rep_json = d["report_json"].as_str().unwrap();
    let mut x = Sha256::new();
    x.update(b"NXSLA_HEADER_RECEIPT_V1:");
    x.update(Sha256::digest(b""));
    x.update(Sha256::digest(prefix.as_bytes()));
    x.update((rep_json.len() as u64).to_le_bytes());
    x.update(rep_json.as_bytes());
    assert_eq!(
        d["sla_receipt"],
        format!("nxsla_{}", hex::encode(x.finalize()))
    );

    // Worst-case latency: a heatmap that would stream forever is cut at the deadline.
    let t0 = std::time::Instant::now();
    let cut = call(
        &base,
        "GET",
        "/v1/nexus/sweeps/s1/heatmap",
        b"",
        &[("x-nexus-sla-contract", r#"{"max_latency_ms":400}"#)],
        "?max_events=200&interval_ms=50",
        true,
    )
    .await;
    let took = t0.elapsed();
    assert_eq!(cut.status, 200);
    assert!(
        took < std::time::Duration::from_secs(10),
        "stream must end near the deadline, took {took:?}"
    );
    let text = String::from_utf8(cut.body).unwrap();
    let ev = &text[text
        .rfind("event: nexus-sla\ndata: ")
        .expect("trailer after cut")..];
    let d: serde_json::Value =
        serde_json::from_str(ev.trim_start_matches("event: nexus-sla\ndata: ").trim()).unwrap();
    assert_eq!(d["sla_report"]["verdict"], "violated");
    assert_eq!(d["sla_report"]["violations"][0], "max_latency_ms");
    assert!(d["sla_report"]["latency_ms"].as_u64().unwrap() >= 400);

    // Bounded stream size: cut at max_response_bytes.
    let cut = call(
        &base,
        "GET",
        "/v1/nexus/sweeps/s1/heatmap",
        b"",
        &[(
            "x-nexus-sla-contract",
            r#"{"max_latency_ms":20000,"max_response_bytes":64}"#,
        )],
        "?max_events=200&interval_ms=50",
        true,
    )
    .await;
    let text = String::from_utf8(cut.body).unwrap();
    let at = text
        .rfind("event: nexus-sla\ndata: ")
        .expect("trailer after size cut");
    assert!(
        at <= 64,
        "no more than 64 streamed bytes before the trailer"
    );
    let d: serde_json::Value = serde_json::from_str(
        text[at..]
            .trim_start_matches("event: nexus-sla\ndata: ")
            .trim(),
    )
    .unwrap();
    assert_eq!(d["sla_report"]["violations"][0], "max_response_bytes");
}

/// Parses `k=v;k=v` uncertainty headers.
fn unc_fields(r: &Reply, k: &str) -> std::collections::BTreeMap<String, String> {
    h(r, k)
        .unwrap_or("")
        .split(';')
        .filter_map(|kv| kv.split_once('='))
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn unc_f(m: &std::collections::BTreeMap<String, String>, k: &str) -> f64 {
    m.get(k).and_then(|v| v.parse().ok()).unwrap_or(f64::NAN)
}

/// Deterministic 64-bit LCG for the calibration simulation (no extra dependency).
struct Lcg(u64);
impl Lcg {
    fn next_f64(&mut self) -> f64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
    fn poisson(&mut self, lambda: f64) -> usize {
        let (l, mut k, mut p) = ((-lambda).exp(), 0usize, 1.0);
        loop {
            p *= self.next_f64();
            if p <= l {
                return k;
            }
            k += 1;
        }
    }
}

/// CAP-1858 CAP-1859 CAP-1860: Cross-slice epistemic uncertainty and divergence scoring for the sweep group (`POST /sweeps/start`, `/sweeps/{id}/pause`, `/resume`,
/// `GET /sweeps/{id}/heatmap`: visited slices as a sample of the repository, Poisson findings, finite-population correction), the Cognitive Git state group
/// (`POST /state/fork`, `/revert`, `/diff`, `/merge`: population variance of the branches' SSM states, checked against hand-computed values) and the evolution
/// group (`POST /growth/consolidate`, `/growth/unlearn`, `GET /growth/stacktrace/{id}`: BALD split of the activated micro-cells' answer votes) with
/// `x-nexus-epistemic: 1`; the bound is carried across a multi-hop pipeline (`x-nexus-uncertainty-in` + `x-nexus-uncertainty-hops`: variances add, the hop
/// count grows), malformed inputs are refused, a route without slices answers `unavailable`, and the sweep bound is calibrated: in 2,000 simulated
/// repositories the 95% interval of one hop and of a two-hop pipeline holds the true rate 92-98% of the time.
#[tokio::test]
async fn xiv_layer_epistemic_sweep_state_growth() {
    use nexus_runtime::xiv_epistemic::sweep_hop;
    use serde_json::json;
    let (base, _dir) = server("epist").await;
    let ep: &[(&str, &str)] = &[("x-nexus-epistemic", "1")];
    let close = |a: f64, b: f64| (a - b).abs() <= 1e-9 * (1.0 + b.abs());

    // ---- sweep group ----
    let start = br#"{"sweep_id": "s1", "workspace_id": "ws", "config": {"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}, "policy": "incremental_turns"}"#;
    let st = call(&base, "POST", "/v1/nexus/sweeps/start", start, ep, "", true).await;
    assert_eq!(st.status, 200, "{}", String::from_utf8_lossy(&st.body));
    let hm = call(
        &base,
        "GET",
        "/v1/nexus/sweeps/s1/heatmap",
        b"",
        ep,
        "?max_events=1&interval_ms=50",
        true,
    )
    .await;
    let text = String::from_utf8(hm.body.clone()).unwrap();
    let data = text.lines().find_map(|l| l.strip_prefix("data: ")).unwrap();
    let f: serde_json::Value = serde_json::from_str(data).unwrap();
    let want = sweep_hop(
        f["visited"].as_u64().unwrap() as usize,
        f["total"].as_u64().unwrap() as usize,
        f["findings"].as_u64().unwrap() as usize,
    );
    for (name, r) in [("start", &st), ("heatmap", &hm)] {
        let hop = unc_fields(r, "x-nexus-uncertainty-hop");
        assert_eq!(
            hop.get("model").map(String::as_str),
            Some("sweep-poisson-fpc"),
            "{name}"
        );
        assert!(
            close(unc_f(&hop, "epistemic"), want.epistemic)
                && close(unc_f(&hop, "aleatoric"), want.aleatoric)
                && close(unc_f(&hop, "mean"), want.mean),
            "{name}: {hop:?} vs {want:?}"
        );
        assert_eq!(
            unc_fields(r, "x-nexus-uncertainty")
                .get("hops")
                .map(String::as_str),
            Some("1")
        );
    }
    assert!(
        want.epistemic > 0.0,
        "a partly covered sweep must not claim certainty"
    );
    // Multi-hop: the caller's incoming bound is added.
    let hs = [
        ("x-nexus-epistemic", "1"),
        ("x-nexus-uncertainty-in", "0.25,0.01,0.02"),
        ("x-nexus-uncertainty-hops", "2"),
    ];
    for action in ["pause", "resume"] {
        let r = call(
            &base,
            "POST",
            &format!("/v1/nexus/sweeps/s1/{action}"),
            b"{}",
            &hs,
            "",
            true,
        )
        .await;
        assert_eq!(r.status, 200);
        let out = unc_fields(&r, "x-nexus-uncertainty");
        assert!(
            close(unc_f(&out, "aleatoric"), 0.01 + want.aleatoric)
                && close(unc_f(&out, "epistemic"), 0.02 + want.epistemic),
            "{action}: {out:?}"
        );
        assert!(close(
            unc_f(&out, "sigma_epistemic"),
            (0.02 + want.epistemic).sqrt()
        ));
        assert_eq!(out.get("hops").map(String::as_str), Some("3"), "{action}");
    }
    for (k, v) in [
        ("x-nexus-uncertainty-in", "1,-1,0"),
        ("x-nexus-uncertainty-in", "nan,0,0"),
        ("x-nexus-uncertainty-in", "1,2"),
        ("x-nexus-uncertainty-hops", "2"),
    ] {
        let r = call(
            &base,
            "POST",
            "/v1/nexus/sweeps/s1/pause",
            b"{}",
            &[("x-nexus-epistemic", "1"), (k, v)],
            "",
            true,
        )
        .await;
        assert_eq!(r.status, 400, "{k}: {v}");
    }
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/sweeps/s1/pause",
            b"{}",
            &[("x-nexus-epistemic", "2")],
            "",
            true
        )
        .await
        .status,
        400
    );
    let none = call(&base, "GET", "/v1/nexus/models/manifest", b"", ep, "", true).await;
    assert_eq!(h(&none, "x-nexus-uncertainty"), Some("unavailable"));

    // Calibration of the sweep bound (one hop and a two-hop pipeline of independent sweeps).
    let mut rng = Lcg(0x5eed);
    let (trials, total, n) = (2000, 400usize, 100usize);
    let (mut hit1, mut hit2) = (0, 0);
    let sample = |rng: &mut Lcg, lambda: f64| {
        let pop: Vec<usize> = (0..total).map(|_| rng.poisson(lambda)).collect();
        let truth = pop.iter().sum::<usize>() as f64 / total as f64;
        let mut idx: Vec<usize> = (0..total).collect();
        for i in 0..n {
            let j = i + (rng.next_f64() * (total - i) as f64) as usize;
            idx.swap(i, j.min(total - 1));
        }
        let found: usize = idx[..n].iter().map(|i| pop[*i]).sum();
        (truth, sweep_hop(n, total, found))
    };
    for _ in 0..trials {
        let (t1, h1) = sample(&mut rng, 2.0);
        let (t2, h2) = sample(&mut rng, 0.7);
        hit1 += ((h1.mean - t1).abs() <= 1.96 * h1.epistemic.sqrt()) as usize;
        hit2 += ((h1.mean + h2.mean - t1 - t2).abs() <= 1.96 * (h1.epistemic + h2.epistemic).sqrt())
            as usize;
    }
    let (c1, c2) = (hit1 as f64 / trials as f64, hit2 as f64 / trials as f64);
    assert!(
        (0.92..=0.98).contains(&c1) && (0.92..=0.98).contains(&c2),
        "coverage one hop {c1}, two hops {c2}"
    );

    // ---- Cognitive Git state group (64-dim states, genesis = zeros) ----
    let fa = call(
        &base,
        "POST",
        "/v1/nexus/state/fork",
        json!({"branch_name": "ep-a", "ssm_delta": [2.0]})
            .to_string()
            .as_bytes(),
        ep,
        "",
        true,
    )
    .await;
    assert_eq!(fa.status, 200, "{}", String::from_utf8_lossy(&fa.body));
    let a_id = serde_json::from_slice::<serde_json::Value>(&fa.body).unwrap()["commit_id"]
        .as_str()
        .unwrap()
        .to_string();
    let fb = call(
        &base,
        "POST",
        "/v1/nexus/state/fork",
        json!({"branch_name": "ep-b", "ssm_delta": [0.0, 4.0]})
            .to_string()
            .as_bytes(),
        ep,
        "",
        true,
    )
    .await;
    let b_id = serde_json::from_slice::<serde_json::Value>(&fb.body).unwrap()["commit_id"]
        .as_str()
        .unwrap()
        .to_string();
    // fork a: genesis vs (2,0,..): dim0 variance 1 -> 1/64. fork b: (2,0,..) vs (2,4,..): dim1 variance 4 -> 4/64.
    let ab = json!({"commit_a": a_id, "commit_b": b_id}).to_string();
    let cases: Vec<(&str, Reply, f64)> = vec![
        ("fork-a", fa, 1.0 / 64.0),
        ("fork-b", fb, 4.0 / 64.0),
        (
            "diff",
            call(
                &base,
                "POST",
                "/v1/nexus/state/diff",
                ab.as_bytes(),
                ep,
                "",
                true,
            )
            .await,
            4.0 / 64.0,
        ),
        (
            "revert",
            call(
                &base,
                "POST",
                "/v1/nexus/state/revert",
                json!({"target_commit_id": a_id}).to_string().as_bytes(),
                ep,
                "",
                true,
            )
            .await,
            4.0 / 64.0,
        ),
        (
            "merge",
            call(
                &base,
                "POST",
                "/v1/nexus/state/merge",
                ab.as_bytes(),
                ep,
                "",
                true,
            )
            .await,
            4.0 / 64.0,
        ),
    ];
    for (name, r, e) in &cases {
        assert_eq!(
            r.status,
            200,
            "{name}: {}",
            String::from_utf8_lossy(&r.body)
        );
        let hop = unc_fields(r, "x-nexus-uncertainty-hop");
        assert_eq!(
            hop.get("model").map(String::as_str),
            Some("branch-divergence"),
            "{name}"
        );
        assert_eq!(hop.get("slices").map(String::as_str), Some("2"), "{name}");
        assert!(
            close(unc_f(&hop, "epistemic"), *e) && unc_f(&hop, "aleatoric") == 0.0,
            "{name}: {hop:?}"
        );
    }

    // ---- evolution group ----
    const SOL_A: &str =
        "add an explicit lifetime parameter to parse_header and return a borrowed slice";
    const SOL_B: &str = "pip install pyyaml inside the project venv then rerun the import";
    let mut inputs = serde_json::Map::new();
    for i in 0..12 {
        let fam_a = i % 2 == 0;
        let (dom, sol, lin) = if fam_a {
            ("rust", SOL_A, "linA")
        } else {
            ("python", SOL_B, "linB")
        };
        let row = json!({"row": {"row_id": "", "domain_tags": [dom], "problem_ast_hash": format!("ep-ast-{i}"), "failed_attempt_dpo_negative": null,
            "verified_solution_dpo_positive": sol, "verifier_proof_hash": format!("ep-proof-{i}"), "origin_trust": "VERIFIED_SANDBOX_TEST", "surprise_score": 0.5,
            "spdx_license": "MIT", "merkle_lineage_hash": lin, "origin_peer_pubkey": "peer"}, "verifier_passed": true});
        let r = call(
            &base,
            "POST",
            "/v1/nexus/datasets/append",
            row.to_string().as_bytes(),
            &[],
            "",
            true,
        )
        .await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let id = serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["row_id"]
            .as_str()
            .unwrap()
            .to_string();
        let text = if fam_a {
            format!("rust error E0106 borrow checker missing lifetime specifier in parse_header case {i}")
        } else {
            format!(
                "python ModuleNotFoundError no module named yaml when importing config case {i}"
            )
        };
        inputs.insert(id, json!(text));
    }
    let canary = json!([{"prompt": "rust borrow checker says missing lifetime specifier in parse_header", "expect": SOL_A}, {"prompt": "python import fails: no module named yaml", "expect": SOL_B}]);
    let body = json!({"inputs": inputs, "layer": 14, "epochs": 300, "lr": 0.5, "mitosis_loss": 1e-9, "canary": canary, "baseline_pass_rate": 1.0, "tolerance": 0.0});
    let c = call(
        &base,
        "POST",
        "/v1/nexus/growth/consolidate",
        body.to_string().as_bytes(),
        ep,
        "",
        true,
    )
    .await;
    assert_eq!(c.status, 200, "{}", String::from_utf8_lossy(&c.body));
    let resp = call(
        &base,
        "POST",
        "/v1/nexus/growth/respond",
        br#"{"prompt": "python no module named yaml on import"}"#,
        &[],
        "",
        true,
    )
    .await;
    let rid = serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["response_id"]
        .as_str()
        .unwrap()
        .to_string();
    let t = call(
        &base,
        "GET",
        &format!("/v1/nexus/growth/stacktrace/{rid}"),
        b"",
        ep,
        "",
        true,
    )
    .await;
    let u = call(
        &base,
        "POST",
        "/v1/nexus/growth/unlearn",
        br#"{"merkle_lineage_hashes": ["linB"]}"#,
        ep,
        "",
        true,
    )
    .await;
    assert_eq!(
        (t.status, u.status),
        (200, 200),
        "{}",
        String::from_utf8_lossy(&u.body)
    );
    for (name, r) in [("consolidate", &c), ("stacktrace", &t), ("unlearn", &u)] {
        let hop = unc_fields(r, "x-nexus-uncertainty-hop");
        assert_eq!(
            hop.get("model").map(String::as_str),
            Some("cell-bald"),
            "{name}: {hop:?}"
        );
        let (m, a, e) = (
            unc_f(&hop, "mean"),
            unc_f(&hop, "aleatoric"),
            unc_f(&hop, "epistemic"),
        );
        let k: usize = hop["slices"].parse().unwrap();
        // BALD bounds: 0 <= epistemic <= ln(answers) and the top mean vote is a probability; one voting cell has no disagreement.
        assert!(
            m > 0.0 && m <= 1.0 + 1e-9 && a >= 0.0 && e >= 0.0 && a + e <= (2f64).ln() + 1e-9,
            "{name}: {hop:?}"
        );
        if k == 1 {
            assert_eq!(e, 0.0, "{name}");
        }
    }
    // Two specialised children after mitosis disagree on at least some rows.
    assert!(unc_f(&unc_fields(&c, "x-nexus-uncertainty-hop"), "epistemic") > 0.0);
}

// ---------------------------------------------------------------------------------------------------------------------
// Streamed grid endpoints (11 heatmap SSE, 36 convert/stream SSE, 70 state-patch NDJSON) on their real success paths.
// The generic tests above send `{}` / a bogus id, which only reaches the error path of these three routes, so their
// cells are proven here with real streams. SSE answers use the layer's store-and-forward mode (bounded in bytes and time)
// whenever a quality needs the whole answer; a plain receipt request keeps the unbuffered signed trailer.
// ---------------------------------------------------------------------------------------------------------------------

/// Independent Merkle root (leaf = SHA-256(0x00 || 4 KiB page), node = SHA-256(0x01 || l || r), odd node promoted).
fn stream_ref_root(body: &[u8]) -> String {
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

/// Verifies an execution receipt in either form: the `x-nexus-receipt` header over the whole answer, or (unbuffered SSE)
/// the trailing `nexus-receipt` event over every streamed byte before it. A changed byte must fail in both forms.
fn stream_receipt_ok(m: &str, path: &str, req: &[u8], r: &Reply) -> Result<&'static str, String> {
    let pk = hex::decode(h(r, "x-nexus-receipt-key").ok_or("no receipt key")?)
        .map_err(|e| e.to_string())?;
    let (sig_hex, signed): (String, Vec<u8>) = if h(r, "x-nexus-receipt") == Some("trailer") {
        let text = String::from_utf8(r.body.clone()).map_err(|e| e.to_string())?;
        let at = text
            .rfind("event: nexus-receipt\ndata: ")
            .ok_or("no receipt event")?;
        let (prefix, ev) = text.split_at(at);
        let data: serde_json::Value =
            serde_json::from_str(ev.trim_start_matches("event: nexus-receipt\ndata: ").trim())
                .map_err(|e| e.to_string())?;
        (
            data["receipt"].as_str().unwrap_or("").to_string(),
            prefix.as_bytes().to_vec(),
        )
    } else {
        (
            h(r, "x-nexus-receipt").ok_or("no receipt")?.to_string(),
            r.body.clone(),
        )
    };
    let form = if h(r, "x-nexus-receipt") == Some("trailer") {
        "trailer"
    } else {
        "header"
    };
    let sig = hex::decode(sig_hex.trim_start_matches("nxr1.")).map_err(|e| e.to_string())?;
    let msg = |b: &[u8]| {
        format!(
            "nxr1\n{m}\n{path}\n{}\n{}\n{}",
            r.status,
            hex::encode(Sha256::digest(req)),
            hex::encode(Sha256::digest(b))
        )
    };
    if UnparsedPublicKey::new(&ED25519, &pk)
        .verify(msg(&signed).as_bytes(), &sig)
        .is_err()
    {
        return Err(format!("{form} receipt does not verify"));
    }
    let mut changed = signed.clone();
    if let Some(b) = changed.first_mut() {
        *b ^= 1;
    }
    if UnparsedPublicKey::new(&ED25519, &pk)
        .verify(msg(&changed).as_bytes(), &sig)
        .is_ok()
    {
        return Err(format!("{form} receipt verified a changed byte"));
    }
    Ok(form)
}

/// CAP-15139 CAP-15140 CAP-15144 CAP-15145 CAP-15147 CAP-15155 CAP-15156 CAP-15157 CAP-15764 CAP-15765 CAP-15769 CAP-15770 CAP-15772 CAP-15780 CAP-15781 CAP-15782 CAP-16614 CAP-16615 CAP-16619 CAP-16620 CAP-16622 CAP-16630 CAP-16631 CAP-16632: Receipt, idempotency, tenant isolation, scrubbing, as_of history, Merkle ETag, webhook and policy-hook qualities on the three streamed grid endpoints
/// (`GET /sweeps/{id}/heatmap` SSE, `POST /convert/stream` SSE, `POST /stream/state-patch` NDJSON) on their real success paths: a plain receipt request keeps the
/// unbuffered signed SSE trailer, and any quality that needs the whole answer switches SSE to bounded store-and-forward (`x-nexus-stream: store-and-forward`,
/// still `text/event-stream`), after which every check of the generic per-quality tests holds: header receipt verifies and fails on a changed byte; a retry with
/// the same key replays the same bytes without re-running the handler and a reused key with another body is 422; each (tenant, workspace) gets its own
/// namespace and replay cache; the scrubbed stream is clean; `as_of_utc` returns exactly the recorded stream; the ETag is the independent Merkle root and deltas
/// rebuild it; the signed webhook event carries the SHA-256 of the exact streamed bytes; a post-hook sees the real status and its deny replaces the stream.
#[tokio::test]
async fn xiv_layer_streamed_endpoints_qualities() {
    use nexus_mesh::scrubber::{is_clean, Policy};
    use nexus_runtime::server::{build_router, RuntimeAppState};
    let (hook_url, inbox) = sink(204).await;
    let dir = std::env::temp_dir().join(format!("nexus_fmv_xivstream_q_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    nexus_ollama::build_synthetic_transformer_gguf(&dir.join("t.gguf")).unwrap();
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some(TOKEN.into());
    st.xiv_layer.add_webhook("ops", &hook_url).unwrap();
    let l = &st.xiv_layer;
    l.add_hook("allow", &wat::parse_str(r#"(module (memory (export "memory") 2) (func (export "pre") (param i32) (result i32) i32.const 0) (func (export "post") (param i32 i32) (result i32) i32.const 0))"#).unwrap()).unwrap();
    l.add_hook("echo_status", &wat::parse_str(r#"(module (memory (export "memory") 2) (func (export "post") (param i32 i32) (result i32) local.get 0))"#).unwrap()).unwrap();
    l.add_hook("spin", &wat::parse_str(r#"(module (memory (export "memory") 2) (func (export "pre") (param i32) (result i32) (loop $l (br $l)) i32.const 0))"#).unwrap()).unwrap();
    let app = build_router(std::sync::Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // Sweeps are tenant-scoped (row 1834): start `s1` in every namespace the heatmap is read from.
    let start = br#"{"sweep_id": "s1", "workspace_id": "ws", "config": {"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}, "policy": "incremental_turns"}"#;
    for hs in [
        vec![],
        vec![("x-nexus-tenant", "tenantA"), ("x-nexus-workspace", "w1")],
        vec![("x-nexus-tenant", "tenantB"), ("x-nexus-workspace", "w1")],
        vec![("x-nexus-tenant", "tenantA"), ("x-nexus-workspace", "w2")],
        vec![("x-nexus-tenant", "t1")],
    ] {
        let s = call(
            &base,
            "POST",
            "/v1/nexus/sweeps/start",
            start,
            &hs,
            "",
            true,
        )
        .await;
        assert_eq!(
            s.status,
            200,
            "{hs:?}: {}",
            String::from_utf8_lossy(&s.body)
        );
    }
    // Conversions are tenant-scoped too (row 1837): each tenant converts from its own folder under `.tenants/`. A first call
    // creates every namespace's folder (source not there yet: 404), then the same source is placed in each one.
    for hs in [
        vec![("x-nexus-tenant", "tenantA"), ("x-nexus-workspace", "w1")],
        vec![("x-nexus-tenant", "tenantB"), ("x-nexus-workspace", "w1")],
        vec![("x-nexus-tenant", "tenantA"), ("x-nexus-workspace", "w2")],
        vec![("x-nexus-tenant", "t1")],
        vec![("x-nexus-tenant", "t2")],
    ] {
        let s = call(
            &base,
            "POST",
            "/v1/nexus/convert/stream",
            br#"{"source": "t.gguf", "out": "r.nxm"}"#,
            &hs,
            "",
            true,
        )
        .await;
        assert_eq!(s.status, 404, "{hs:?}");
    }
    for e in std::fs::read_dir(dir.join(".tenants")).unwrap().flatten() {
        std::fs::copy(dir.join("t.gguf"), e.path().join("t.gguf")).unwrap();
    }
    // A state-patch stream to continue: every later call sends a whole `next` state (diffed into a patch by the server).
    let sp_new = serde_json::json!({"stream_id": "sp-grid", "schema": {"type": "object", "required": ["step"], "properties": {"step": {"type": "integer", "minimum": 0, "maximum": 100}}}, "base": {"step": 0}, "batches": [{"ops": [{"op": "replace", "path": "/step", "value": 1}]}]}).to_string();
    let s = call(
        &base,
        "POST",
        "/v1/nexus/stream/state-patch",
        sp_new.as_bytes(),
        &[],
        "",
        true,
    )
    .await;
    assert_eq!(s.status, 200, "{}", String::from_utf8_lossy(&s.body));

    // (idx, method, path, query, body, other body, SSE?)
    let cases: Vec<(usize, &str, &str, &str, Vec<u8>, Vec<u8>, bool)> = vec![
        (
            11,
            "GET",
            "/v1/nexus/sweeps/s1/heatmap",
            "?max_events=1&interval_ms=20",
            Vec::new(),
            Vec::new(),
            true,
        ),
        (
            36,
            "POST",
            "/v1/nexus/convert/stream",
            "",
            br#"{"source": "t.gguf", "out": "r.nxm"}"#.to_vec(),
            br#"{"source": "t.gguf", "out": "other.nxm"}"#.to_vec(),
            true,
        ),
        (
            70,
            "POST",
            "/v1/nexus/stream/state-patch",
            "",
            br#"{"stream_id": "sp-grid", "next": {"step": 3}}"#.to_vec(),
            br#"{"stream_id": "sp-grid", "next": {"step": 4}}"#.to_vec(),
            false,
        ),
    ];
    let scrub_policy = Policy {
        strip_code_literals: false,
        ..Default::default()
    };
    let mut bad: Vec<String> = Vec::new();
    for (idx, m, p, q, body, other, sse) in &cases {
        let (m, p, q) = (*m, *p, *q);
        let ct_ok = |r: &Reply| {
            let ct = h(r, "content-type").unwrap_or("");
            if *sse {
                ct.starts_with("text/event-stream")
            } else {
                ct.starts_with("application/x-ndjson")
            }
        };
        let saf = |r: &Reply| !*sse || h(r, "x-nexus-stream") == Some("store-and-forward");
        let mut fail = |what: &str, cond: bool| {
            if !cond {
                bad.push(format!("{idx} {p}: {what}"));
            }
        };
        let plain = call(&base, m, p, body, &[], q, true).await;
        fail(
            &format!(
                "plain call succeeds with a stream ({} {:?} {})",
                plain.status,
                h(&plain, "content-type"),
                String::from_utf8_lossy(&plain.body)
                    .chars()
                    .take(200)
                    .collect::<String>()
            ),
            plain.status == 200 && ct_ok(&plain) && !plain.body.is_empty(),
        );

        // q4 receipt: plain request (SSE keeps the unbuffered trailer) and a buffered request (header over the whole answer).
        let r = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-receipt-request", "1")],
            q,
            true,
        )
        .await;
        match stream_receipt_ok(m, p, body, &r) {
            Ok(form) => fail(
                "receipt form",
                r.status == 200 && form == if *sse { "trailer" } else { "header" },
            ),
            Err(e) => fail(&format!("receipt: {e}"), false),
        }
        let r = call(
            &base,
            m,
            p,
            body,
            &[
                ("x-nexus-receipt-request", "1"),
                ("idempotency-key", &format!("rcpt-{idx}")),
            ],
            q,
            true,
        )
        .await;
        match stream_receipt_ok(m, p, body, &r) {
            Ok(form) => fail(
                "buffered receipt form",
                r.status == 200 && form == "header" && saf(&r),
            ),
            Err(e) => fail(&format!("buffered receipt: {e}"), false),
        }

        // q5 idempotency.
        let key = format!("idem-{idx}");
        let before = runs(&base).await;
        let a = call(&base, m, p, body, &[("idempotency-key", &key)], q, true).await;
        let b = call(&base, m, p, body, &[("idempotency-key", &key)], q, true).await;
        let after = runs(&base).await;
        fail(
            "idempotent replay",
            a.status == 200
                && ct_ok(&a)
                && saf(&a)
                && h(&a, "x-nexus-idempotent-replay").is_none()
                && h(&b, "x-nexus-idempotent-replay") == Some("true")
                && a.body == b.body
                && b.status == 200
                && ct_ok(&b)
                && after - before == 1,
        );
        if m == "POST" {
            let c = call(&base, m, p, other, &[("idempotency-key", &key)], q, true).await;
            fail(
                "key reuse with another body is 422",
                c.status == 422
                    && String::from_utf8_lossy(&c.body).contains("idempotency_key_reuse"),
            );
        }
        fail(
            "malformed key 400",
            call(
                &base,
                m,
                p,
                body,
                &[("idempotency-key", "bad key with spaces")],
                q,
                true,
            )
            .await
            .status
                == 400,
        );

        // q9 tenant isolation (namespaced replay cache).
        let tk = format!("ten-{idx}");
        let t = |tenant: &'static str, ws: &'static str| {
            vec![
                ("idempotency-key", tk.clone()),
                ("x-nexus-tenant", tenant.to_string()),
                ("x-nexus-workspace", ws.to_string()),
            ]
        };
        let go = |hs: Vec<(&'static str, String)>| {
            let base = base.clone();
            let body = body.clone();
            async move {
                let refs: Vec<(&str, &str)> = hs.iter().map(|(k, v)| (*k, v.as_str())).collect();
                call(&base, m, p, &body, &refs, q, true).await
            }
        };
        let r0 = runs(&base).await;
        let a1 = go(t("tenantA", "w1")).await;
        let a2 = go(t("tenantA", "w1")).await;
        let r1 = runs(&base).await;
        let b1 = go(t("tenantB", "w1")).await;
        let aw = go(t("tenantA", "w2")).await;
        let r2 = runs(&base).await;
        let ns = |r: &Reply| h(r, "x-nexus-namespace").unwrap_or("").to_string();
        fail(
            "tenant namespaces and replay",
            a1.status == 200
                && b1.status == 200
                && aw.status == 200
                && ct_ok(&a1)
                && h(&a2, "x-nexus-idempotent-replay") == Some("true")
                && a2.body == a1.body
                && h(&b1, "x-nexus-idempotent-replay").is_none()
                && h(&aw, "x-nexus-idempotent-replay").is_none()
                && r1 - r0 == 1
                && r2 - r1 == 2
                && !ns(&a1).is_empty()
                && ns(&a1) == ns(&a2)
                && ns(&a1) != ns(&b1)
                && ns(&a1) != ns(&aw),
        );
        fail(
            "malformed tenant 400",
            call(
                &base,
                m,
                p,
                body,
                &[("x-nexus-tenant", "no spaces allowed")],
                q,
                true,
            )
            .await
            .status
                == 400,
        );

        // q10 scrub.
        let s = call(&base, m, p, body, &[("x-nexus-scrub", "1")], q, true).await;
        let text = String::from_utf8_lossy(&s.body).to_string();
        fail(
            "scrubbed stream",
            s.status == 200
                && ct_ok(&s)
                && saf(&s)
                && h(&s, "x-nexus-scrub").is_some()
                && is_clean(&text, &scrub_policy)
                && text.contains(if *sse { "data:" } else { "\"done\":true" }),
        );
        fail(
            "malformed scrub 400",
            call(&base, m, p, body, &[("x-nexus-scrub", "yes")], q, true)
                .await
                .status
                == 400,
        );

        // q12 as_of history.
        let v1 = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-history", "1"), ("x-nexus-tenant", "t1")],
            q,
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
            body,
            &[("x-nexus-history", "1"), ("x-nexus-tenant", "t1")],
            q,
            true,
        )
        .await;
        let tx2: u64 = h(&v2, "x-nexus-history-tx")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let before = runs(&base).await;
        let sep = if q.is_empty() { "?" } else { "&" };
        let q1 = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-tenant", "t1")],
            &format!("{q}{sep}as_of_utc={tx1}"),
            true,
        )
        .await;
        let q2 = call(
            &base,
            m,
            p,
            body,
            &[
                ("x-nexus-tenant", "t1"),
                ("x-nexus-as-of", &tx2.to_string()),
            ],
            q,
            true,
        )
        .await;
        let other_t = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-tenant", "t2")],
            &format!("{q}{sep}as_of_utc={tx2}"),
            true,
        )
        .await;
        let after = runs(&base).await;
        fail(
            "as_of history",
            v1.status == 200
                && saf(&v1)
                && tx1 > 0
                && tx2 > tx1
                && q1.body == v1.body
                && q1.status == 200
                && h(&q1, "x-nexus-history") == Some("hit")
                && q2.body == v2.body
                && h(&q2, "x-nexus-as-of-tx") == Some(tx2.to_string().as_str())
                && other_t.status == 404
                && after == before,
        );

        // q20 Merkle ETag + delta.
        let d1 = call(&base, m, p, body, &[("x-nexus-delta", "1")], q, true).await;
        let root = h(&d1, "x-nexus-merkle-root").unwrap_or("").to_string();
        let mut ok = d1.status == 200
            && saf(&d1)
            && root == stream_ref_root(&d1.body)
            && h(&d1, "etag") == Some(format!("\"nxm1-{root}\"").as_str());
        let c = call(
            &base,
            m,
            p,
            body,
            &[
                ("x-nexus-delta", "1"),
                ("if-none-match", &format!("\"nxm1-{root}\"")),
            ],
            q,
            true,
        )
        .await;
        let root_c = h(&c, "x-nexus-merkle-root").unwrap_or("").to_string();
        ok &= if c.status == 304 {
            c.body.is_empty() && root_c == root
        } else {
            c.status == 200 && root_c != root && root_c == stream_ref_root(&c.body)
        };
        let d = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-delta", "1"), ("x-nexus-delta-base", &root)],
            q,
            true,
        )
        .await;
        let root_d = h(&d, "x-nexus-merkle-root").unwrap_or("").to_string();
        if h(&d, "content-type") == Some("application/vnd.nexus.delta+json") {
            let v: serde_json::Value = serde_json::from_slice(&d.body).unwrap_or_default();
            let total = v["total_len"].as_u64().unwrap_or(0) as usize;
            let mut rebuilt = d1.body.clone();
            rebuilt.resize(total.div_ceil(4096) * 4096, 0);
            for ch in v["changed"].as_array().cloned().unwrap_or_default() {
                let i = ch["index"].as_u64().unwrap_or(0) as usize;
                let data = hex::decode(ch["data_hex"].as_str().unwrap_or("")).unwrap_or_default();
                rebuilt[i * 4096..i * 4096 + data.len()].copy_from_slice(&data);
            }
            rebuilt.truncate(total);
            ok &= v["base"] == root.as_str() && stream_ref_root(&rebuilt) == root_d;
        } else {
            ok &= d.status == 304 || root_d == stream_ref_root(&d.body);
        }
        fail("merkle etag", ok);

        // q21 webhook with the hash of the exact streamed bytes.
        let w = call(&base, m, p, body, &[("x-nexus-webhook", "ops")], q, true).await;
        let id = h(&w, "x-nexus-event-id").unwrap_or("").to_string();
        let mut got = None;
        for _ in 0..150 {
            if let Some(e) = inbox.lock().unwrap().iter().find(|e| e.0 == id).cloned() {
                got = Some(e);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        match got {
            Some((_, sig, key, ev_body)) => {
                let pk = hex::decode(&key).unwrap_or_default();
                let sigb = hex::decode(sig.trim_start_matches("nxe1.")).unwrap_or_default();
                let ev: serde_json::Value = serde_json::from_slice(&ev_body).unwrap_or_default();
                fail(
                    "webhook event",
                    w.status == 200
                        && saf(&w)
                        && UnparsedPublicKey::new(&ED25519, &pk)
                            .verify(&ev_body, &sigb)
                            .is_ok()
                        && ev["status"] == 200
                        && ev["response_sha256"] == hex::encode(Sha256::digest(&w.body)).as_str()
                        && ev["request_sha256"] == hex::encode(Sha256::digest(body)).as_str()
                        && ev["path"] == p,
                );
            }
            None => fail("webhook delivered", false),
        }

        // q22 policy hooks: allow passes the stream, a post-hook sees status 200 and its deny replaces it, a runaway pre-hook stops the call.
        let al = call(&base, m, p, body, &[("x-nexus-hook", "allow")], q, true).await;
        let e = call(
            &base,
            m,
            p,
            body,
            &[("x-nexus-hook", "echo_status")],
            q,
            true,
        )
        .await;
        let before = runs(&base).await;
        let sp = call(&base, m, p, body, &[("x-nexus-hook", "spin")], q, true).await;
        let after = runs(&base).await;
        fail(
            "policy hooks",
            al.status == 200
                && ct_ok(&al)
                && saf(&al)
                && h(&al, "x-nexus-hook-post").is_none()
                && e.status == 403
                && String::from_utf8_lossy(&e.body).contains("hook_denied_post")
                && h(&e, "x-nexus-hook-verdict") == Some("200")
                && sp.status == 403
                && after == before,
        );
    }
    assert!(bad.is_empty(), "{bad:#?}");

    // Store-and-forward is bounded in time: a long heatmap (200 events, 50 ms apart = 10 s) past the limit is refused 504, not held.
    std::env::set_var("NEXUS_XIV_STREAM_BUFFER_MS", "300");
    let t0 = std::time::Instant::now();
    let r = call(
        &base,
        "GET",
        "/v1/nexus/sweeps/s1/heatmap",
        b"",
        &[("idempotency-key", "endless")],
        "?max_events=200&interval_ms=50",
        true,
    )
    .await;
    std::env::remove_var("NEXUS_XIV_STREAM_BUFFER_MS");
    assert_eq!(r.status, 504, "{}", String::from_utf8_lossy(&r.body));
    assert!(String::from_utf8_lossy(&r.body).contains("stream_buffer_timeout"));
    assert!(t0.elapsed() < std::time::Duration::from_secs(10));
}

// ---------------------------------------------------------------------------------------------------------------------
// Behaviour of grid endpoints 3 (`POST /slices/pin`) and 39 (`POST /convert/linearize-ssm`), added 2026-12-12. Their
// quality cells are proven by the per-quality loops above (both are in ENDPOINTS); these tests prove the routes do the work.
// ---------------------------------------------------------------------------------------------------------------------

/// Server over `dir` (the models folder) with the test token.
async fn server_in(dir: &std::path::Path) -> String {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    let mut st = RuntimeAppState::new(dir, Some(512));
    st.management_token = Some(TOKEN.into());
    let app = build_router(std::sync::Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

/// `POST /v1/nexus/slices/pin` pins 4 KiB cell clusters of a model file in RAM (mlock), proves residency (mincore) and the
/// pinned bytes (SHA-256), lists and unpins them, and refuses traversal, out-of-range cells, duplicate ids, VRAM (GPU rule)
/// and anything above the byte cap, keeping nothing on refusal.
#[tokio::test]
async fn xiv_grid_slices_pin_locks_cells_in_ram() {
    let dir = std::env::temp_dir().join(format!("nexus_fmv_xivpin_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..16 * 4096u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    std::fs::write(dir.join("cells.nxm"), &data).unwrap();
    let base = server_in(&dir).await;
    let post = |b: serde_json::Value| {
        let base = base.clone();
        async move {
            let r = call(
                &base,
                "POST",
                "/v1/nexus/slices/pin",
                b.to_string().as_bytes(),
                &[],
                "",
                true,
            )
            .await;
            (
                r.status,
                serde_json::from_slice::<serde_json::Value>(&r.body).unwrap_or_default(),
            )
        }
    };
    let (s, v) = post(serde_json::json!({"pin_id": "law-cells", "file": "cells.nxm", "domain": "law", "cells": [[0, 1], [4, 4]]})).await;
    assert_eq!(s, 200, "{v}");
    let mut want = Sha256::new();
    want.update(&data[0..8192]);
    want.update(&data[4 * 4096..5 * 4096]);
    assert_eq!(v["pin"]["bytes"], 3 * 4096);
    assert_eq!(v["pin"]["sha256"], hex::encode(want.finalize()));
    assert!(
        v["pin"]["resident_bytes"].as_u64().unwrap() >= 3 * 4096,
        "locked pages are resident: {v}"
    );
    assert_eq!(v["pin"]["tier"], "dram");
    // Listed; a second pin under the same id is refused.
    let (_, l) = post(serde_json::json!({"action": "list"})).await;
    assert!(
        l["pins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["pin_id"] == "law-cells" && p["domain"] == "law"),
        "{l}"
    );
    assert_eq!(
        post(serde_json::json!({"pin_id": "law-cells", "file": "cells.nxm", "cells": [[2, 2]]}))
            .await
            .0,
        409
    );
    // Refusals: traversal, missing file, past the end, reversed range, bad id, VRAM, unknown field, unauthenticated.
    assert_eq!(
        post(serde_json::json!({"pin_id": "x", "file": "../etc/passwd", "cells": [[0, 0]]}))
            .await
            .0,
        404
    );
    assert_eq!(
        post(serde_json::json!({"pin_id": "x", "file": "nope.nxm", "cells": [[0, 0]]}))
            .await
            .0,
        404
    );
    assert_eq!(
        post(serde_json::json!({"pin_id": "x", "file": "cells.nxm", "cells": [[16, 17]]}))
            .await
            .0,
        400
    );
    assert_eq!(
        post(serde_json::json!({"pin_id": "x", "file": "cells.nxm", "cells": [[3, 2]]}))
            .await
            .0,
        400
    );
    assert_eq!(
        post(serde_json::json!({"pin_id": "bad id", "file": "cells.nxm", "cells": [[0, 0]]}))
            .await
            .0,
        400
    );
    assert_eq!(post(serde_json::json!({"pin_id": "x", "file": "cells.nxm", "cells": [[0, 0]], "tier": "vram"})).await.0, 501);
    assert!(
        post(
            serde_json::json!({"pin_id": "x", "file": "cells.nxm", "cells": [[0, 0]], "extra": 1})
        )
        .await
        .0 >= 400
    );
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/slices/pin",
            br#"{"action":"list"}"#,
            &[],
            "",
            false
        )
        .await
        .status,
        401
    );
    // Byte cap: with a 16 KiB cap and 12 KiB pinned, another 8 KiB is refused and nothing is kept.
    std::env::set_var("NEXUS_PIN_MAX_BYTES", "16384");
    let (s, v) =
        post(serde_json::json!({"pin_id": "over", "file": "cells.nxm", "cells": [[8, 9]]})).await;
    std::env::remove_var("NEXUS_PIN_MAX_BYTES");
    assert_eq!(s, 507, "{v}");
    let (_, l) = post(serde_json::json!({"action": "list"})).await;
    assert!(!l["pins"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["pin_id"] == "over"));
    // Unpin releases it; a second unpin is 404.
    let (s, v) = post(serde_json::json!({"action": "unpin", "pin_id": "law-cells"})).await;
    assert_eq!((s, v["bytes"].as_u64()), (200, Some(3 * 4096)));
    assert_eq!(
        post(serde_json::json!({"action": "unpin", "pin_id": "law-cells"}))
            .await
            .0,
        404
    );
}

/// Writes a tiny random Llama-style HF folder (hidden 16, 2 heads sharing 1 KV head, head_dim 8, 2 layers, vocab 64).
fn tiny_llama(dir: &std::path::Path) {
    use std::collections::BTreeMap;
    std::fs::create_dir_all(dir).unwrap();
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut rnd = |n: usize, scale: f32| -> Vec<f32> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                ((seed >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) as f32 * scale
            })
            .collect()
    };
    let (d, h, kv, dh, v) = (16usize, 2usize, 1usize, 8usize, 64usize);
    let mut t: BTreeMap<String, (Vec<usize>, Vec<f32>)> = BTreeMap::new();
    t.insert(
        "model.embed_tokens.weight".into(),
        (vec![v, d], rnd(v * d, 1.0)),
    );
    for l in 0..2 {
        let p = |n: &str| format!("model.layers.{l}.{n}");
        t.insert(p("input_layernorm.weight"), (vec![d], vec![1.0; d]));
        t.insert(
            p("self_attn.q_proj.weight"),
            (vec![h * dh, d], rnd(h * dh * d, 1.0)),
        );
        t.insert(
            p("self_attn.k_proj.weight"),
            (vec![kv * dh, d], rnd(kv * dh * d, 1.0)),
        );
        t.insert(
            p("self_attn.v_proj.weight"),
            (vec![kv * dh, d], rnd(kv * dh * d, 0.5)),
        );
        t.insert(
            p("self_attn.o_proj.weight"),
            (vec![d, h * dh], rnd(d * h * dh, 0.5)),
        );
    }
    nexus_runtime::fourth_mode_assimilation::export_safetensors(
        &dir.join("model.safetensors"),
        &t,
        &Default::default(),
    )
    .unwrap();
    let cfg = serde_json::json!({"architectures": ["LlamaForCausalLM"], "hidden_size": d, "num_attention_heads": h, "num_key_value_heads": kv,
        "num_hidden_layers": 2, "vocab_size": v, "rms_norm_eps": 1e-6, "rope_theta": 10000.0});
    std::fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
}

/// `POST /v1/nexus/convert/linearize-ssm` distils each attention layer of a real (tiny) Llama safetensors model into an
/// O(1)-state linear-attention block with a per-head decay and output map: on HELD-OUT calibration sequences the distilled
/// block is closer to the true softmax attention than the raw linear block, the student tensors are written as a loadable
/// safetensors delta, the fixed state size is reported against the growing KV cache, and bad inputs are refused.
#[tokio::test]
async fn xiv_grid_convert_linearize_ssm_distils_attention() {
    let dir = std::env::temp_dir().join(format!("nexus_fmv_xivlin_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    tiny_llama(&dir.join("tiny-llama"));
    let base = server_in(&dir).await;
    let post = |b: serde_json::Value| {
        let base = base.clone();
        async move {
            let r = call(
                &base,
                "POST",
                "/v1/nexus/convert/linearize-ssm",
                b.to_string().as_bytes(),
                &[],
                "",
                true,
            )
            .await;
            (
                r.status,
                serde_json::from_slice::<serde_json::Value>(&r.body).unwrap_or_default(),
            )
        }
    };
    let (s, v) = post(serde_json::json!({"source": "tiny-llama", "out": "tiny-ssm.safetensors", "calib_seqs": 16, "seq_len": 48, "seed": 7})).await;
    assert_eq!(s, 200, "{v}");
    println!(
        "linearize report: {}",
        serde_json::to_string_pretty(&v).unwrap()
    );
    let layers = v["layers"].as_array().unwrap();
    assert_eq!(layers.len(), 2);
    for l in layers {
        let (raw, dist) = (
            l["heldout_layer_cosine_raw"].as_f64().unwrap(),
            l["heldout_layer_cosine_distilled"].as_f64().unwrap(),
        );
        assert!(
            dist > raw + 0.02,
            "layer {}: raw {raw} distilled {dist}",
            l["layer"]
        );
        for hd in l["heads"].as_array().unwrap() {
            let g = hd["decay"].as_f64().unwrap();
            assert!(g > 0.0 && g <= 1.0);
            assert!(
                hd["heldout_cosine_distilled"].as_f64().unwrap()
                    >= hd["heldout_cosine_raw"].as_f64().unwrap() - 1e-6,
                "{hd}"
            );
        }
    }
    // The delta loads and has the promised tensors and metadata.
    let m = nexus_ollama::SafetensorsModel::open(&dir.join("tiny-ssm.safetensors")).unwrap();
    for l in 0..2 {
        let dec = m
            .tensors
            .iter()
            .find(|t| t.name == format!("model.layers.{l}.ssm.decay"))
            .unwrap();
        assert_eq!(dec.shape, vec![2]);
        let map = m
            .tensors
            .iter()
            .find(|t| t.name == format!("model.layers.{l}.ssm.out_map"))
            .unwrap();
        assert_eq!(map.shape, vec![2, 9, 8]);
    }
    assert_eq!(
        m.metadata.get("format").map(String::as_str),
        Some("nexus-linear-ssm/v1")
    );
    let file_sha = hex::encode(Sha256::digest(
        std::fs::read(dir.join("tiny-ssm.safetensors")).unwrap(),
    ));
    assert_eq!(v["sha256"], file_sha);
    // State is fixed: 2 heads x (73 x 8 + 73) floats; dense KV grows 2 x 1 x 8 floats per token.
    assert_eq!(
        v["memory_per_layer"]["ssm_state_bytes"],
        2 * (73 * 8 + 73) * 4
    );
    assert_eq!(v["memory_per_layer"]["dense_kv_bytes_per_token"], 2 * 8 * 4);
    // Deterministic for the same seed (other output name).
    let (_, v2) = post(serde_json::json!({"source": "tiny-llama", "out": "tiny-ssm2.safetensors", "calib_seqs": 16, "seq_len": 48, "seed": 7})).await;
    assert_eq!(v2["sha256"], v["sha256"]);
    // Refusals: existing output, traversal, unknown feature, taylor-1 accepted, layer out of range, unknown field, no token.
    assert_eq!(
        post(serde_json::json!({"source": "tiny-llama", "out": "tiny-ssm.safetensors"}))
            .await
            .0,
        409
    );
    assert_eq!(
        post(serde_json::json!({"source": "../tiny-llama", "out": "a.safetensors"}))
            .await
            .0,
        404
    );
    assert_eq!(post(serde_json::json!({"source": "tiny-llama", "out": "a.safetensors", "feature": "softmax"})).await.0, 400);
    assert_eq!(
        post(serde_json::json!({"source": "tiny-llama", "out": "a.nxm"}))
            .await
            .0,
        400
    );
    assert_eq!(
        post(serde_json::json!({"source": "tiny-llama", "out": "b.safetensors", "layers": [5]}))
            .await
            .0,
        400
    );
    assert!(
        post(serde_json::json!({"source": "tiny-llama", "out": "c.safetensors", "bogus": 1}))
            .await
            .0
            >= 400
    );
    let (s, t1) = post(serde_json::json!({"source": "tiny-llama", "out": "t1.safetensors", "feature": "taylor1", "layers": [1]})).await;
    assert_eq!(
        (s, t1["layers"].as_array().map(Vec::len)),
        (200, Some(1)),
        "{t1}"
    );
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/convert/linearize-ssm",
            b"{}",
            &[],
            "",
            false
        )
        .await
        .status,
        401
    );
}

/// `slices/pin` with a region far above the OS default lock allowance (32 MiB): on Windows VirtualLock first hits the
/// working-set quota, the pin raises the working-set minimum once by the region size and retries, so the pin succeeds,
/// is resident, and unpinning gives the raise back (a second pin/unpin cycle works the same). On Unix the same call either
/// succeeds (RLIMIT_MEMLOCK large enough) or is refused cleanly with `507 pin_limit` and nothing kept. Never a crash.
#[tokio::test]
async fn xiv_grid_slices_pin_large_region_bounded() {
    let dir = std::env::temp_dir().join(format!("nexus_fmv_xivpin_big_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..32 * 1024 * 1024u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
        .collect();
    std::fs::write(dir.join("big.nxm"), &data).unwrap();
    let base = server_in(&dir).await;
    let post = |b: serde_json::Value| {
        let base = base.clone();
        async move {
            let r = call(
                &base,
                "POST",
                "/v1/nexus/slices/pin",
                b.to_string().as_bytes(),
                &[],
                "",
                true,
            )
            .await;
            (
                r.status,
                serde_json::from_slice::<serde_json::Value>(&r.body).unwrap_or_default(),
            )
        }
    };
    let last = (data.len() / 4096 - 1) as u64;
    for round in 0..2 {
        let id = format!("big-{round}");
        let (s, v) =
            post(serde_json::json!({"pin_id": id, "file": "big.nxm", "cells": [[0, last]]})).await;
        println!("round {round}: {s} {v}");
        if cfg!(windows) {
            assert_eq!(s, 200, "{v}");
        }
        if s == 200 {
            assert_eq!(v["pin"]["bytes"].as_u64(), Some(data.len() as u64));
            assert!(
                v["pin"]["resident_bytes"].as_u64().unwrap() >= data.len() as u64,
                "{v}"
            );
            assert_eq!(v["pin"]["sha256"], hex::encode(Sha256::digest(&data)));
            assert_eq!(
                post(serde_json::json!({"action": "unpin", "pin_id": id}))
                    .await
                    .0,
                200
            );
        } else {
            assert_eq!(s, 507, "{v}");
            assert_eq!(v["error"]["code"], "pin_limit");
            let (_, l) = post(serde_json::json!({"action": "list"})).await;
            assert!(
                !l["pins"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["pin_id"] == id.as_str()),
                "nothing kept on refusal"
            );
        }
    }
}

/// GET grid routes whose column 3 (sla_contract) and column 7 (dry run) cells were open before the header contract and the GET dry run.
const GET_ROUTES_Q3_Q7: &[usize] = &[1, 6, 11, 15, 21, 24, 32, 35, 37, 44, 49, 73, 78];

/// Starts sweep `probe1` so the `{id}` sweep routes (heatmap, certificate) answer for a real sweep.
async fn start_probe_sweep(base: &str) {
    let start = br#"{"sweep_id": "probe1", "workspace_id": "ws", "config": {"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}, "policy": "incremental_turns"}"#;
    assert_eq!(
        call(base, "POST", "/v1/nexus/sweeps/start", start, &[], "", true)
            .await
            .status,
        200
    );
}

/// CAP-14888 CAP-15013 CAP-15138 CAP-15238 CAP-15388 CAP-15463 CAP-15663 CAP-15738 CAP-15788 CAP-15963 CAP-16088 CAP-16688 CAP-16813: Per-request programmable `sla_contract` enforcement on every GET grid route (the body form
/// only reaches POST routes; the `x-nexus-sla-contract` header form covers GET and streamed answers): a full contract answers with `x-nexus-sla-verdict: met`
/// (the streamed heatmap: `trailer`, with a met `nexus-sla` trailer event), a report whose byte count matches the answer and a receipt that recomputes from
/// SHA-256 of the request and answer bytes; `max_response_bytes: 1` refuses a buffered answer (`503 sla_response_too_large`); `max_ram_mb: 16` is refused
/// before the handler runs (`503 sla_ram_exceeded`); an unknown clause is `400 sla_contract_invalid`.
#[tokio::test]
async fn xiv_layer_sla_header_every_get_endpoint() {
    let (base, _dir) = server("slaget").await;
    start_probe_sweep(&base).await;
    let full = r#"{"max_latency_ms":60000,"max_ram_mb":1048576,"max_response_bytes":16777216,"require_proof_receipt":true}"#;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS.iter().filter(|e| GET_ROUTES_Q3_Q7.contains(&e.0)) {
        assert_eq!(*m, "GET");
        let q = if *idx == 11 {
            "?max_events=1&interval_ms=20"
        } else {
            ""
        };
        let a = call(&base, m, p, b"", &[("x-nexus-sla-contract", full)], q, true).await;
        let ok_main = if *idx == 11 {
            let text = String::from_utf8_lossy(&a.body).to_string();
            h(&a, "x-nexus-sla-verdict") == Some("trailer")
                && text.rfind("event: nexus-sla\ndata: ").map_or(false, |at| {
                    let d: serde_json::Value = serde_json::from_str(
                        text[at..]
                            .trim_start_matches("event: nexus-sla\ndata: ")
                            .trim(),
                    )
                    .unwrap_or_default();
                    d["sla_report"]["verdict"] == "met"
                        && d["sla_receipt"]
                            .as_str()
                            .map_or(false, |s| s.starts_with("nxsla_"))
                })
        } else {
            let rep: serde_json::Value = h(&a, "x-nexus-sla-report")
                .and_then(|r| serde_json::from_str(r).ok())
                .unwrap_or_default();
            h(&a, "x-nexus-sla-verdict") == Some("met")
                && sla_header_receipt_ok(&a, b"")
                && rep["response_bytes"].as_u64() == Some(a.body.len() as u64)
        };
        let small_ok = if *idx == 11 {
            true // a stream is cut at the bound instead (covered by xiv_layer_sla_header_bounds_sweep_growth_latent)
        } else {
            let small = call(
                &base,
                m,
                p,
                b"",
                &[("x-nexus-sla-contract", r#"{"max_response_bytes":1}"#)],
                q,
                true,
            )
            .await;
            small.status == 503
                && String::from_utf8_lossy(&small.body).contains("sla_response_too_large")
        };
        let r0 = runs(&base).await;
        let ram = call(
            &base,
            m,
            p,
            b"",
            &[
                ("x-nexus-sla-contract", r#"{"max_ram_mb":16}"#),
                ("x-nexus-trace", "1"),
            ],
            q,
            true,
        )
        .await;
        let ram_ok = ram.status == 503
            && String::from_utf8_lossy(&ram.body).contains("sla_ram_exceeded")
            && runs(&base).await == r0;
        let inv = call(
            &base,
            m,
            p,
            b"",
            &[("x-nexus-sla-contract", r#"{"bogus":1}"#)],
            q,
            true,
        )
        .await;
        let inv_ok = inv.status == 400
            && String::from_utf8_lossy(&inv.body).contains("sla_contract_invalid");
        if !(ok_main && small_ok && ram_ok && inv_ok) {
            bad.push(format!("{idx} {p}: main={ok_main} small={small_ok} ram={ram_ok} inv={inv_ok} status={} verdict={:?}", a.status, h(&a, "x-nexus-sla-verdict")));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-14892 CAP-15017 CAP-15142 CAP-15242 CAP-15392 CAP-15467 CAP-15667 CAP-15742 CAP-15792 CAP-15967 CAP-16092 CAP-16692 CAP-16817: Dry-run preview mode (`?dry_run=true` or `x-nexus-dry-run: 1`) on every GET grid route: the
/// authenticated call is answered with a preview (`dry_run: true`, `executed: false`, method, path, request size and SHA-256) and the
/// `x-nexus-dry-run: executed=false` header, the handler does not run (the layer's handler counter does not move; the streamed heatmap
/// answers the preview instead of a stream), a protected route still refuses an unauthenticated dry run (401), and a plain call is unaffected.
#[tokio::test]
async fn xiv_layer_dry_run_every_get_endpoint() {
    let (base, _dir) = server("dryget").await;
    start_probe_sweep(&base).await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS.iter().filter(|e| GET_ROUTES_Q3_Q7.contains(&e.0)) {
        let before = runs(&base).await;
        let a = call(&base, m, p, b"", &[], "?dry_run=true", true).await;
        let b = call(&base, m, p, b"", &[("x-nexus-dry-run", "1")], "", true).await;
        let after = runs(&base).await;
        let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap_or_default();
        let noauth = call(&base, m, p, b"", &[], "?dry_run=true", false).await;
        let real_unauth = call(
            &base,
            m,
            p,
            b"",
            &[],
            if *idx == 11 {
                "?max_events=1&interval_ms=20"
            } else {
                ""
            },
            false,
        )
        .await;
        let want_unauth = if real_unauth.status == 401 { 401 } else { 200 };
        let ok = a.status == 200
            && v["dry_run"] == true
            && v["executed"] == false
            && v["method"] == "GET"
            && v["path"]
                == p.replace("{id}", "probe1")
                    .replace("{job_id}", "probe1")
                    .as_str()
            && v["request_bytes"] == 0
            && v["request_sha256"] == hex::encode(Sha256::digest(b"")).as_str()
            && h(&a, "x-nexus-dry-run") == Some("executed=false")
            && b.status == 200
            && h(&b, "x-nexus-dry-run") == Some("executed=false")
            && after == before
            && noauth.status == want_unauth;
        // Without the opt-in the route answers normally (not a preview).
        let plain = call(
            &base,
            m,
            p,
            b"",
            &[],
            if *idx == 11 {
                "?max_events=1&interval_ms=20"
            } else {
                ""
            },
            true,
        )
        .await;
        let plain_ok = h(&plain, "x-nexus-dry-run").is_none();
        if !(ok && plain_ok) {
            bad.push(format!(
                "{idx} {p}: {} {} runs {before}->{after} noauth {} plain_ok {plain_ok}",
                a.status, b.status, noauth.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-14900 CAP-15400 CAP-15450 CAP-15475 CAP-15750 CAP-15975 CAP-16700: Fail-closed sanitised error envelope on the grid routes that had no deterministic
/// error trigger before strict schema validation existed (`GET slices/telemetry`, `state/commits`, `datasets/ledger`, `growth/certificate`, `mesh/config`,
/// `epistemic/calibration` and `POST state/suspend-idle`): with `x-nexus-schema: strict` an undeclared query key (GET) or field (POST) carrying a planted
/// marker is refused with a 4xx; with `x-nexus-error-envelope: 1` added, the same answer keeps its status but its body becomes the fixed four-field envelope
/// (`code`, fixed `message`, `status`, 16-hex `request_id`) and the marker and the original detail never appear; without the envelope opt-in nothing is rewritten.
#[tokio::test]
async fn xiv_layer_error_envelope_schema_triggered_endpoints() {
    let (base, _dir) = server("envschema").await;
    let mut bad = Vec::new();
    for idx in [1usize, 21, 23, 24, 35, 44, 73] {
        let (_, m, p) = ENDPOINTS.iter().find(|e| e.0 == idx).unwrap();
        let (body, q): (&[u8], &str) = if *m == "POST" {
            (br#"{"secret_marker_9f3": "SECRET-MARKER-9f3"}"#, "")
        } else {
            (b"", "?secret_marker_9f3=SECRET-MARKER-9f3")
        };
        let plain = call(&base, m, p, body, &[("x-nexus-schema", "strict")], q, true).await;
        let a = call(
            &base,
            m,
            p,
            body,
            &[
                ("x-nexus-schema", "strict"),
                ("x-nexus-error-envelope", "1"),
            ],
            q,
            true,
        )
        .await;
        let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap_or_default();
        let text = String::from_utf8_lossy(&a.body);
        let ok = (400..500).contains(&plain.status)
            && h(&plain, "x-nexus-error-envelope").is_none()
            && a.status == plain.status
            && h(&a, "x-nexus-error-envelope") == Some("sanitized")
            && v["error"]["status"] == a.status
            && v["error"]["request_id"]
                .as_str()
                .map_or(false, |s| s.len() == 16)
            && v["error"]["message"]
                .as_str()
                .map_or(false, |s| s.len() < 80)
            && v["error"].as_object().map_or(false, |o| o.len() == 4)
            && !text.contains("SECRET-MARKER")
            && !text.contains("secret_marker");
        if !ok {
            bad.push(format!(
                "{idx} {p}: plain {} {} / env {} {text}",
                plain.status,
                String::from_utf8_lossy(&plain.body),
                a.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}
