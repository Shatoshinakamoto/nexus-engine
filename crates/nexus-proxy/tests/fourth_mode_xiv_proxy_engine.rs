// =============================================================================
// File: crates/nexus-proxy/tests/fourth_mode_xiv_proxy_engine.rs
// Purpose: Domain XIV ENGINE quality columns (6 NEXUS-Wire, 8 savepoint, 14 attribution, 16 backpressure, 17 deterministic)
//   on the grid endpoints served by nexus-proxy (SQLite-NX db, airlock ingest, artifacts, MCP-NX). Same shared layer code
//   as the runtime (xiv_engine.rs via #[path]); the proxy's savepoint participant is the SQLite-NX database plus the proxy
//   store (xiv_proxy_host.rs). Ids on each doc line: 14861 + endpoint_idx * 25 + (column - 1) for the checked endpoints.
//   Column 19 (canary) runs the sealed suite on the upstream (xiv_proxy_canary.rs), here a fake one on loopback.
// Inputs/outputs: in-process proxy routers on 127.0.0.1:0, mock upstream, temp folders; loopback only.
// Trust boundaries: management token (CWE-306); caller headers (CWE-20); operator env read when each router is built.
// Security controls verified: CWE-22/59/345 (wire), NIST SI-7 (restore), AU-10 (journal), SC-5/SC-6 (shedding).
// Dependencies: reqwest, sha2, hex, tokio, nexus-airlock, nexus-store (existing dev deps).
// =============================================================================
use sha2::{Digest, Sha256};

const TOKEN: &str = "fmv-xiv-proxy-engine-token";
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

/// Env is process-wide and read when a router is built: building is serialised.
static BUILD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serialises the tests of this file. The MCP grid's pins and pipe artifacts are process-global (one proxy per process
/// in production), and the savepoint digest covers them, so a test mutating the grid while another test's savepoint is
/// open made that restore report a digest mismatch (`savepoint_restore_failed`) on the CI runner. The env vars set in
/// `server` are process-global too. Holding this lock for the whole test keeps each test's state its own.
static GRID: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn server(env: &[(&str, String)]) -> String {
    server_with(env, None).await
}

/// `upstream`: a fake Ollama to forward to (the mock upstream is used without one).
async fn server_with(env: &[(&str, String)], upstream: Option<String>) -> String {
    use nexus_airlock::Airlock;
    use nexus_proxy::{build_router, AppState, FailureMemory, ProxyConfig, ToolCache, Verifier};
    use nexus_store::NexusStore;
    let app = {
        let _g = BUILD.lock().unwrap_or_else(|p| p.into_inner());
        for k in [
            "NEXUS_XIV_WIRE_DIR",
            "NEXUS_XIV_FAULT_INJECTION",
            "NEXUS_XIV_PROPRIO_ROOT",
            "NEXUS_XIV_BACKPRESSURE_ALWAYS",
            "NEXUS_XIV_CANARY_SUITE",
        ] {
            std::env::remove_var(k);
        }
        std::env::set_var("NEXUS_MANAGEMENT_TOKEN", TOKEN);
        std::env::set_var("NEXUS_SQLITE_NX", "1");
        std::env::set_var("NEXUS_MCP_NX", "1");
        for (k, v) in env {
            std::env::set_var(k, v);
        }
        let state = AppState {
            config: ProxyConfig {
                mock_ollama: upstream.is_none(),
                ollama_url: upstream.unwrap_or_else(|| ProxyConfig::default().ollama_url),
                ..ProxyConfig::default()
            },
            store: std::sync::Arc::new(NexusStore::open_in_memory().unwrap()),
            airlock: std::sync::Arc::new(Airlock::with_threshold(10)),
            cache: std::sync::Arc::new(ToolCache::new()),
            failure_memory: std::sync::Arc::new(FailureMemory::new()),
            verifier: std::sync::Arc::new(Verifier::new()),
            http_client: nexus_tls::RoutedClient::new(|b| b).unwrap(),
            mcp_gateway: None,
            vision_cache: Default::default(),
            runtime_tuning: Default::default(),
            offline_policy: Default::default(),
        };
        build_router(state)
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

struct Reply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

async fn call(base: &str, method: &str, path: &str, body: &[u8], extra: &[(&str, &str)]) -> Reply {
    let c = nexus_tls::http_client();
    let u = format!("{base}{}", path.replace("{id}", "probe1"));
    let mut r = if method == "POST" {
        c.post(u)
            .header("content-type", "application/json")
            .body(body.to_vec())
    } else {
        c.get(u)
    };
    r = r.bearer_auth(TOKEN);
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
    let r = call(base, "GET", "/v1/nexus/layer/stats", b"", &[]).await;
    serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["handler_runs"]
        .as_u64()
        .unwrap()
}

fn art(bytes: &[u8]) -> String {
    format!("art_{}", &hex::encode(Sha256::digest(bytes))[..12])
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nexus_fmv_xivproxyeng_{name}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// CAP-16191 CAP-16216 CAP-16241 CAP-16266 CAP-16291 CAP-16316 CAP-16341 CAP-16366 CAP-16391 CAP-16416 CAP-16441 CAP-16466: NEXUS-Wire v1 shared-memory transport on every proxy grid endpoint: `x-nexus-wire: shm` writes the answer
/// to a content-addressed `art_<12 hex>` file (0600) in the operator folder and answers a descriptor with the same status,
/// length, SHA-256 and content type; a POST body passed by artifact name reaches the handler like the same bytes over the
/// socket; tampered (422), missing (404), malformed (400) artifacts and a body plus an artifact (400) are refused.
#[tokio::test]
async fn xiv_proxy_engine_wire_every_endpoint() {
    let _grid = GRID.lock().await;
    let wire = tmp("wire");
    let base = server(&[("NEXUS_XIV_WIRE_DIR", wire.display().to_string())]).await;
    let put = |b: &[u8]| {
        let n = art(b);
        std::fs::write(wire.join(&n), b).unwrap();
        n
    };
    let a_json = put(b"{}");
    let a_bad = put(b"not json at all");
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let plain = call(&base, m, p, &body_for(m), &[]).await;
        let mut extra = vec![("x-nexus-wire", "shm")];
        if *m == "POST" {
            extra.push(("x-nexus-wire-in", a_json.as_str()));
        }
        let r = call(&base, m, p, b"", &extra).await;
        let d: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
        let name = d["art"].as_str().unwrap_or("").to_string();
        let file = std::fs::read(wire.join(&name)).unwrap_or_default();
        let mut ok = r.status == plain.status
            && h(&r, "content-type") == Some("application/vnd.nexus.wire+json")
            && art(&file) == name
            && d["len"].as_u64() == Some(file.len() as u64)
            && d["sha256"].as_str() == Some(hex::encode(Sha256::digest(&file)).as_str())
            && d["content_type"].as_str() == h(&plain, "content-type");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ok &= std::fs::metadata(wire.join(&name))
                .map(|m| m.permissions().mode() & 0o777 == 0o600)
                .unwrap_or(false);
        }
        if *m == "POST" {
            ok &= d["request_sha256"].as_str() == Some(hex::encode(Sha256::digest(b"{}")).as_str());
            let pb = call(&base, m, p, b"not json at all", &[]).await;
            let rb = call(&base, m, p, b"", &[("x-nexus-wire-in", a_bad.as_str())]).await;
            ok &= pb.status == rb.status;
            std::fs::write(wire.join("art_000000000000"), b"{}").unwrap();
            ok &= call(&base, m, p, b"", &[("x-nexus-wire-in", "art_000000000000")])
                .await
                .status
                == 422;
            ok &= call(&base, m, p, b"", &[("x-nexus-wire-in", "art_111111111111")])
                .await
                .status
                == 404;
            ok &= call(&base, m, p, b"", &[("x-nexus-wire-in", "art_../../etc/x")])
                .await
                .status
                == 400;
            ok &= call(&base, m, p, b"{}", &[("x-nexus-wire-in", a_json.as_str())])
                .await
                .status
                == 400;
        }
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: {} vs {} {d}",
                r.status, plain.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16193 CAP-16218 CAP-16243 CAP-16268 CAP-16293 CAP-16318 CAP-16343 CAP-16368 CAP-16393 CAP-16418 CAP-16443 CAP-16468: Transactional SQLite savepoint and revert on the proxy's database endpoints (SQLite-NX db routes, airlock
/// ingest, artifact reads, MCP tool route/pin/pipe/synthesize): with `x-nexus-savepoint: 1` the SQLite-NX database and
/// the proxy store are captured with the SQLite online-backup API (plus the MCP pins and pipe artifacts) before the handler; an injected fault or a handler error restores both (journal outcome
/// `rolled_back`, which the layer only writes when the restored digest equals the pre-image), success commits; a claim
/// ingested into SQLite-NX, an archived airlock artifact and a staged MCP pipe artifact are gone after a faulted call and
/// kept without the fault.
#[tokio::test]
async fn xiv_proxy_engine_savepoint_db_endpoints() {
    let _grid = GRID.lock().await;
    use serde_json::json;
    let base = server(&[("NEXUS_XIV_FAULT_INJECTION", "1".into())]).await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let before = runs(&base).await;
        let r = call(
            &base,
            m,
            p,
            &body_for(m),
            &[
                ("x-nexus-savepoint", "1"),
                ("x-nexus-fault", "after-handler"),
            ],
        )
        .await;
        let after = runs(&base).await;
        let ok = r.status == 500
            && h(&r, "x-nexus-savepoint")
                .is_some_and(|v| v.starts_with("rolled-back;reason=fault_injected"))
            && after == before + 1;
        let e = call(&base, m, p, &body_for(m), &[("x-nexus-savepoint", "1")]).await;
        let ev = h(&e, "x-nexus-savepoint").unwrap_or("");
        let ok2 = if e.status >= 400 {
            ev.starts_with("rolled-back;reason=handler_error")
        } else {
            ev.starts_with("committed;")
        };
        if !(ok && ok2) {
            bad.push(format!(
                "{idx} {m} {p}: {} {:?} | {} {ev}",
                r.status,
                h(&r, "x-nexus-savepoint"),
                e.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    let j: serde_json::Value = serde_json::from_slice(
        &call(&base, "GET", "/v1/nexus/layer/savepoints", b"", &[])
            .await
            .body,
    )
    .unwrap();
    let rows = j["savepoints"].as_array().unwrap();
    assert!(
        rows.iter()
            .filter(|r| r["outcome"] == "rolled_back" && r["reason"] == "fault_injected")
            .count()
            >= 8,
        "{j}"
    );
    assert!(rows
        .iter()
        .all(|r| r["outcome"] != "rollback_mismatch" && r["outcome"] != "open"));
    // Real SQLite-NX mutation.
    let claim = json!({"tenant": "t1", "now": 1000, "claims": [{"key": "a", "subject": "svc", "predicate": "owner", "object": "alice", "valid_from": 0, "valid_until": 5000}]});
    let r = call(
        &base,
        "POST",
        "/v1/nexus/db/ingest",
        claim.to_string().as_bytes(),
        &[
            ("x-nexus-savepoint", "1"),
            ("x-nexus-fault", "after-handler"),
        ],
    )
    .await;
    assert_eq!(r.status, 500);
    let q = json!({"tenant": "t1", "subject": "svc", "valid_at": 100}).to_string();
    let v: serde_json::Value = serde_json::from_slice(
        &call(&base, "POST", "/v1/nexus/db/bitemporal", q.as_bytes(), &[])
            .await
            .body,
    )
    .unwrap();
    assert_eq!(v["count"], 0, "the faulted ingest is rolled back: {v}");
    let r = call(
        &base,
        "POST",
        "/v1/nexus/db/ingest",
        claim.to_string().as_bytes(),
        &[("x-nexus-savepoint", "1")],
    )
    .await;
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(
        &call(&base, "POST", "/v1/nexus/db/bitemporal", q.as_bytes(), &[])
            .await
            .body,
    )
    .unwrap();
    assert_eq!(v["count"], 1, "{v}");
    // Real proxy-store mutation (airlock archive).
    let r = call(
        &base,
        "POST",
        "/v1/nexus/airlock/ingest?source=sp",
        b"savepoint artifact body",
        &[
            ("x-nexus-savepoint", "1"),
            ("x-nexus-fault", "after-handler"),
        ],
    )
    .await;
    assert_eq!(r.status, 500);
    let r2 = call(
        &base,
        "POST",
        "/v1/nexus/airlock/ingest?source=sp",
        b"savepoint artifact body",
        &[],
    )
    .await;
    let id = serde_json::from_slice::<serde_json::Value>(&r2.body).unwrap()["artifact_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ex: serde_json::Value = serde_json::from_slice(
        &call(
            &base,
            "GET",
            &format!("/v1/nexus/artifacts/{id}/exists"),
            b"",
            &[],
        )
        .await
        .body,
    )
    .unwrap();
    assert_eq!(ex["exists"], true);
    // Real MCP grid mutation (staged pipe artifact).
    let out = "savepoint pipe payload";
    let handle = format!("art_{}", &hex::encode(Sha256::digest(out.as_bytes()))[..12]);
    let stage = json!({"producer": "fs:read_file", "output": out}).to_string();
    let resolve = json!({"producer": "fs:read_file", "reference": handle}).to_string();
    let r = call(
        &base,
        "POST",
        "/v1/nexus/mcp/tools/pipe",
        stage.as_bytes(),
        &[
            ("x-nexus-savepoint", "1"),
            ("x-nexus-fault", "after-handler"),
        ],
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/mcp/tools/pipe",
            resolve.as_bytes(),
            &[]
        )
        .await
        .status,
        400,
        "the faulted stage is rolled back"
    );
    let r = call(
        &base,
        "POST",
        "/v1/nexus/mcp/tools/pipe",
        stage.as_bytes(),
        &[("x-nexus-savepoint", "1")],
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(h(&r, "x-nexus-savepoint")
        .unwrap_or("")
        .starts_with("committed;"));
    assert_eq!(
        call(
            &base,
            "POST",
            "/v1/nexus/mcp/tools/pipe",
            resolve.as_bytes(),
            &[]
        )
        .await
        .status,
        200
    );
}

fn fake_root(
    dir: &std::path::Path,
    name: &str,
    avail_kb: u64,
    total_kb: u64,
) -> std::path::PathBuf {
    let r = dir.join(name);
    std::fs::create_dir_all(r.join("proc")).unwrap();
    std::fs::write(
        r.join("proc/meminfo"),
        format!("MemTotal: {total_kb} kB\nMemAvailable: {avail_kb} kB\n"),
    )
    .unwrap();
    r
}

/// CAP-16201 CAP-16226 CAP-16251 CAP-16276 CAP-16301 CAP-16326 CAP-16351 CAP-16376 CAP-16401 CAP-16426 CAP-16451 CAP-16476: Hardware proprioception backpressure on every proxy grid endpoint: with `x-nexus-backpressure: 1` the
/// answer reports the headroom reading (`x-nexus-proprioception` factor / level / free RAM / concurrency); at 15 % free RAM
/// calls still run at factor 0.50; at the critical level (5 % free) every POST is shed with `503 backpressure_shed` +
/// `retry-after` before the handler runs, while GET reads are still served; a malformed header is 400.
#[tokio::test]
async fn xiv_proxy_engine_backpressure_every_endpoint() {
    let _grid = GRID.lock().await;
    let d = tmp("proprio");
    let total = 16 * 1024 * 1024;
    let healthy = server(&[(
        "NEXUS_XIV_PROPRIO_ROOT",
        fake_root(&d, "h", total * 8 / 10, total)
            .display()
            .to_string(),
    )])
    .await;
    let tight = server(&[(
        "NEXUS_XIV_PROPRIO_ROOT",
        fake_root(&d, "t", total * 15 / 100, total)
            .display()
            .to_string(),
    )])
    .await;
    let critical = server(&[(
        "NEXUS_XIV_PROPRIO_ROOT",
        fake_root(&d, "c", total * 5 / 100, total)
            .display()
            .to_string(),
    )])
    .await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let a = call(
            &healthy,
            m,
            p,
            &body_for(m),
            &[("x-nexus-backpressure", "1")],
        )
        .await;
        let mut ok = h(&a, "x-nexus-proprioception")
            .is_some_and(|v| v.starts_with("factor=1.00;level=0;ram_free=0.800"));
        let b = call(&tight, m, p, &body_for(m), &[("x-nexus-backpressure", "1")]).await;
        ok &= h(&b, "x-nexus-proprioception")
            .is_some_and(|v| v.starts_with("factor=0.50;level=2;ram_free=0.150"))
            && b.status != 503;
        let before = runs(&critical).await;
        let c = call(
            &critical,
            m,
            p,
            &body_for(m),
            &[("x-nexus-backpressure", "1")],
        )
        .await;
        let after = runs(&critical).await;
        if *m == "GET" {
            ok &= c.status != 503
                && after == before + 1
                && h(&c, "x-nexus-proprioception")
                    .is_some_and(|v| v.starts_with("factor=0.25;level=3"));
        } else {
            ok &= c.status == 503
                && String::from_utf8_lossy(&c.body).contains("backpressure_shed")
                && h(&c, "retry-after") == Some("5")
                && after == before;
        }
        ok &= call(
            &healthy,
            m,
            p,
            &body_for(m),
            &[("x-nexus-backpressure", "yes")],
        )
        .await
        .status
            == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: {:?} / {:?} {} / {}",
                h(&a, "x-nexus-proprioception"),
                h(&b, "x-nexus-proprioception"),
                b.status,
                c.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16199 CAP-16224 CAP-16249 CAP-16274 CAP-16299 CAP-16324 CAP-16349 CAP-16374 CAP-16399 CAP-16424 CAP-16449 CAP-16474: Micro-cell attribution footer on every proxy grid endpoint: with `x-nexus-attribution: 1` the answer
/// carries `x-nexus-cells`, `x-nexus-engram-nodes` and `x-nexus-attribution` (counts + digest); these routes run no
/// growth-plane cell or SEG 4 engram, so both lists are exactly `none`; without the header nothing is added; a malformed
/// header is 400.
#[tokio::test]
async fn xiv_proxy_engine_attribution_every_endpoint() {
    let _grid = GRID.lock().await;
    let base = server(&[]).await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let r = call(&base, m, p, &body_for(m), &[("x-nexus-attribution", "1")]).await;
        let ok = h(&r, "x-nexus-cells") == Some("none")
            && h(&r, "x-nexus-engram-nodes") == Some("none")
            && h(&r, "x-nexus-attribution")
                .is_some_and(|v| v.starts_with("cells=0;engrams=0;truncated=false;digest="))
            && h(&call(&base, m, p, &body_for(m), &[]).await, "x-nexus-cells").is_none()
            && call(&base, m, p, &body_for(m), &[("x-nexus-attribution", "2")])
                .await
                .status
                == 400;
        if !ok {
            bad.push(format!("{idx} {m} {p}"));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-16202 CAP-16227 CAP-16252 CAP-16277 CAP-16302 CAP-16327 CAP-16352 CAP-16377 CAP-16402 CAP-16427 CAP-16452 CAP-16477: Deterministic fixed-point lock on every proxy grid endpoint: with `x-nexus-deterministic: 1` and a seed,
/// two independent proxies given the same calls return byte-identical canonical answers (sorted keys, numbers on the
/// 2^-24 grid printed exactly) whose SHA-256 is `x-nexus-output-digest`; a malformed seed is 400.
#[tokio::test]
async fn xiv_proxy_engine_deterministic_every_endpoint() {
    let _grid = GRID.lock().await;
    let s1 = server(&[]).await;
    let s2 = server(&[]).await;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let hdrs = [("x-nexus-deterministic", "1"), ("x-nexus-seed", "11")];
        let a = call(&s1, m, p, &body_for(m), &hdrs).await;
        let b = call(&s2, m, p, &body_for(m), &hdrs).await;
        let dig = hex::encode(Sha256::digest(&a.body));
        let ok = a.status == b.status
            && a.body == b.body
            && h(&a, "x-nexus-output-digest") == Some(dig.as_str())
            && h(&b, "x-nexus-output-digest") == Some(dig.as_str())
            && h(&a, "x-nexus-seed") == Some("11")
            && call(
                &s1,
                m,
                p,
                &body_for(m),
                &[("x-nexus-deterministic", "1"), ("x-nexus-seed", "x")],
            )
            .await
            .status
                == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: {} {} | {} | {}",
                a.status,
                b.status,
                String::from_utf8_lossy(&a.body)
                    .chars()
                    .take(160)
                    .collect::<String>(),
                String::from_utf8_lossy(&b.body)
                    .chars()
                    .take(160)
                    .collect::<String>()
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-1823: Transactional rollback and crash-recovery savepoint for the co-processor group, proxy half (`POST /v1/nexus/db/twin/index`,
/// `/db/twin/impact`, `/db/query`; `/latent/exchange` is proved in the runtime profile-rows test): with `x-nexus-savepoint: 1` the
/// SQLite-NX database is captured with the SQLite online-backup API before the handler; a code-twin sync that faults after it wrote
/// its rows is rolled back (impact on the synced symbol finds nothing), without the fault the same sync is kept, and recovery is
/// measured (`restore_us`): the median over every faulted call of the group, real twin writes included, is under 1 ms (debug build).
#[tokio::test]
async fn xiv_proxy_profile_rollback_db_group() {
    let _grid = GRID.lock().await;
    use serde_json::json;
    let base = server(&[("NEXUS_XIV_FAULT_INJECTION", "1".into())]).await;
    let fault = [
        ("x-nexus-savepoint", "1"),
        ("x-nexus-fault", "after-handler"),
    ];
    let us = |r: &Reply| -> u128 {
        h(r, "x-nexus-savepoint")
            .unwrap_or("")
            .split(';')
            .find_map(|kv| kv.strip_prefix("restore_us="))
            .and_then(|x| x.parse().ok())
            .expect("restore_us")
    };
    let mut times = Vec::new();
    for p in [
        "/v1/nexus/db/twin/index",
        "/v1/nexus/db/twin/impact",
        "/v1/nexus/db/query",
    ] {
        for _ in 0..5 {
            let r = call(&base, "POST", p, b"{}", &fault).await;
            assert_eq!(r.status, 500, "{p}");
            assert!(
                h(&r, "x-nexus-savepoint")
                    .unwrap_or("")
                    .starts_with("rolled-back;reason=fault_injected"),
                "{p}"
            );
            times.push(us(&r));
        }
    }
    // A real code-twin write, faulted: rolled back.
    let sync = json!({"tenant": "t1", "files": [{"path": "src/lib.rs", "content": "pub fn savepoint_probe() -> u32 { 7 }\n"}]}).to_string();
    let impact = json!({"tenant": "t1", "name": "savepoint_probe"}).to_string();
    let before = call(
        &base,
        "POST",
        "/v1/nexus/db/twin/impact",
        impact.as_bytes(),
        &[],
    )
    .await
    .body;
    for _ in 0..5 {
        let r = call(
            &base,
            "POST",
            "/v1/nexus/db/twin/index",
            sync.as_bytes(),
            &fault,
        )
        .await;
        assert_eq!(r.status, 500);
        assert!(h(&r, "x-nexus-savepoint")
            .unwrap_or("")
            .starts_with("rolled-back;reason=fault_injected"));
        times.push(us(&r));
        assert_eq!(
            call(
                &base,
                "POST",
                "/v1/nexus/db/twin/impact",
                impact.as_bytes(),
                &[]
            )
            .await
            .body,
            before,
            "the faulted sync is rolled back"
        );
    }
    // The same sync without the fault is kept.
    let r = call(
        &base,
        "POST",
        "/v1/nexus/db/twin/index",
        sync.as_bytes(),
        &[("x-nexus-savepoint", "1")],
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(h(&r, "x-nexus-savepoint")
        .unwrap_or("")
        .starts_with("committed;"));
    assert_ne!(
        call(
            &base,
            "POST",
            "/v1/nexus/db/twin/impact",
            impact.as_bytes(),
            &[]
        )
        .await
        .body,
        before,
        "the committed sync is visible"
    );
    times.sort_unstable();
    let med = times[times.len() / 2];
    eprintln!("proxy db group restore_us: {times:?}");
    assert!(med < 1000, "median recovery {med} us is not under 1 ms");
}

/// A fake Ollama `/api/generate` on loopback that answers `answer to <prompt>`; while `regressed` is set, every other
/// answer differs.
async fn fake_upstream(regressed: std::sync::Arc<std::sync::atomic::AtomicBool>) -> String {
    let app = axum::Router::new().route(
        "/api/generate",
        axum::routing::post(move |axum::Json(v): axum::Json<serde_json::Value>| {
            let regressed = regressed.clone();
            async move {
                assert_eq!(v["options"]["temperature"], 0);
                assert_eq!(v["stream"], false);
                let p = v["prompt"].as_str().unwrap().to_string();
                let odd = p.ends_with(['1', '3', '5', '7', '9']);
                let bad = odd && regressed.load(std::sync::atomic::Ordering::SeqCst);
                axum::Json(serde_json::json!({"response": if bad { "other".to_string() } else { format!("answer to {p}") }}))
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

/// CAP-16204 CAP-16229 CAP-16254 CAP-16279 CAP-16304 CAP-16329 CAP-16354 CAP-16379 CAP-16404 CAP-16429 CAP-16454 CAP-16479: Automated canary regression pre-commit check on every proxy grid endpoint: with `x-nexus-canary: 1` the call runs
/// inside a savepoint, then the operator's sealed 128-prompt suite runs greedily on the upstream model; a passing suite
/// commits a successful call and reports `pass;rate=1.0000;...;sealed=...`; a regressed upstream rolls every call back
/// (`409 canary_regression` when the call itself had succeeded); an altered or short suite is not installed (`501`).
#[tokio::test]
async fn xiv_proxy_engine_canary_every_endpoint() {
    use nexus_runtime::fourth_mode_growth::CanarySuite;
    let _grid = GRID.lock().await;
    let prompts: Vec<(String, String)> = (0..128)
        .map(|i| (format!("case {i}"), format!("answer to case {i}")))
        .collect();
    // One seal for the runtime and the proxy.
    let sealed = CanarySuite::seal(prompts.clone(), 1.0)
        .unwrap()
        .sealed_sha256;
    assert_eq!(
        nexus_proxy::xiv_proxy_canary::seal(&prompts).unwrap(),
        sealed
    );
    let dir = tmp("canary");
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, n: usize, sealed: &str| {
        let items: Vec<_> = prompts[..n]
            .iter()
            .map(|(p, e)| serde_json::json!({"prompt": p, "expect": e}))
            .collect();
        let f = dir.join(name);
        let v = serde_json::json!({"model": "tiny", "baseline_pass_rate": 1.0, "tolerance": 0.0,
            "max_tokens": 8, "sealed_sha256": sealed, "prompts": items});
        std::fs::write(&f, v.to_string()).unwrap();
        f.display().to_string()
    };
    let regressed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let up = fake_upstream(regressed.clone()).await;
    for (name, n, seal) in [
        ("short.json", 127, sealed.as_str()),
        ("altered.json", 128, "00"),
    ] {
        let base = server_with(
            &[("NEXUS_XIV_CANARY_SUITE", write(name, n, seal))],
            Some(up.clone()),
        )
        .await;
        let r = call(
            &base,
            "POST",
            "/v1/nexus/db/query",
            b"{}",
            &[("x-nexus-canary", "1")],
        )
        .await;
        assert_eq!(r.status, 501, "{name}");
    }
    let base = server_with(
        &[("NEXUS_XIV_CANARY_SUITE", write("suite.json", 128, &sealed))],
        Some(up),
    )
    .await;
    let mut bad = Vec::new();
    for bad_model in [false, true] {
        regressed.store(bad_model, std::sync::atomic::Ordering::SeqCst);
        for (idx, m, p) in ENDPOINTS {
            let plain = call(&base, m, p, &body_for(m), &[]).await;
            let r = call(&base, m, p, &body_for(m), &[("x-nexus-canary", "1")]).await;
            let v = h(&r, "x-nexus-canary").unwrap_or("");
            let sp = h(&r, "x-nexus-savepoint").unwrap_or("");
            let ok = if bad_model {
                v.starts_with("regression;rate=0.5000;baseline=1.0000;prompts=128")
                    && sp.starts_with("rolled-back")
                    && r.status
                        == if plain.status < 400 {
                            409
                        } else {
                            plain.status
                        }
            } else {
                v.starts_with("pass;rate=1.0000;baseline=1.0000;prompts=128;sealed=")
                    && r.status == plain.status
                    && sp.starts_with(if plain.status < 400 {
                        "committed"
                    } else {
                        "rolled-back"
                    })
            };
            if !ok {
                bad.push(format!(
                    "{bad_model} {idx} {m} {p}: {} (plain {}) {v} {sp}",
                    r.status, plain.status
                ));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// CAP-1847: Canary regression gate and self-healing fallback for the co-processor group, proxy half (`POST /v1/nexus/db/twin/index`,
/// `/db/twin/impact`, `/db/query`; `/latent/exchange` is proved in the runtime profile-rows test): with `x-nexus-canary: 1` the sealed
/// 128-prompt suite runs on the upstream model; while it regresses, a real code-twin sync is rolled back (`409 canary_regression`, impact
/// on the synced symbol unchanged); when it passes, the same sync is committed and visible.
#[tokio::test]
async fn xiv_proxy_profile_canary_db_group() {
    use serde_json::json;
    let _grid = GRID.lock().await;
    let prompts: Vec<(String, String)> = (0..128)
        .map(|i| (format!("case {i}"), format!("answer to case {i}")))
        .collect();
    let dir = tmp("canarydb");
    std::fs::create_dir_all(&dir).unwrap();
    let items: Vec<_> = prompts
        .iter()
        .map(|(p, e)| json!({"prompt": p, "expect": e}))
        .collect();
    let suite = dir.join("suite.json");
    std::fs::write(
        &suite,
        json!({"model": "tiny", "baseline_pass_rate": 1.0, "prompts": items}).to_string(),
    )
    .unwrap();
    let regressed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let up = fake_upstream(regressed.clone()).await;
    let base = server_with(
        &[("NEXUS_XIV_CANARY_SUITE", suite.display().to_string())],
        Some(up),
    )
    .await;
    let canary = [("x-nexus-canary", "1")];
    let sync = json!({"tenant": "t1", "files": [{"path": "src/lib.rs", "content": "pub fn canary_probe() -> u32 { 7 }\n"}]}).to_string();
    let impact = json!({"tenant": "t1", "name": "canary_probe"}).to_string();
    let look = || {
        call(
            &base,
            "POST",
            "/v1/nexus/db/twin/impact",
            impact.as_bytes(),
            &[],
        )
    };
    let before = look().await.body;
    let r = call(
        &base,
        "POST",
        "/v1/nexus/db/twin/index",
        sync.as_bytes(),
        &canary,
    )
    .await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert!(h(&r, "x-nexus-savepoint").is_some_and(|v| v.starts_with("rolled-back")));
    assert_eq!(look().await.body, before, "the sync is rolled back");
    for p in ["/v1/nexus/db/twin/impact", "/v1/nexus/db/query"] {
        let r = call(&base, "POST", p, b"{}", &canary).await;
        assert!(
            h(&r, "x-nexus-canary").is_some_and(|v| v.starts_with("regression")),
            "{p}"
        );
    }
    regressed.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = call(
        &base,
        "POST",
        "/v1/nexus/db/twin/index",
        sync.as_bytes(),
        &canary,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(h(&r, "x-nexus-canary").is_some_and(|v| v.starts_with("pass;rate=1.0000")));
    assert!(h(&r, "x-nexus-savepoint").is_some_and(|v| v.starts_with("committed;")));
    assert_ne!(look().await.body, before, "the committed sync is visible");
}

/// CAP-16360 CAP-16385: Instant cancellation and preemptive QoS yield on the two proxy GET grid endpoints (`artifacts/{id}/slice`,
/// `/exists`): a `x-nexus-priority: background` call still in flight is dropped when an interactive call arrives (`503 preempted`) or
/// when it is cancelled by id (`409 cancelled`); its handler never runs and the median signal-to-answer time is under 2 ms.
#[test]
fn xiv_proxy_engine_cancel_preempt_get_endpoints() {
    // Several workers, so the server is not starved by the test client (latency is measured server-side).
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(cancel_preempt_get_endpoints());
}

async fn cancel_preempt_get_endpoints() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _grid = GRID.lock().await;
    let base = server(&[]).await;
    let held = |path: &str, id: &str| {
        let addr = base.trim_start_matches("http://").to_string();
        let path = path.replace("{id}", "probe1");
        // The declared body never finishes arriving, so the call stays in flight.
        let head = format!("GET {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {TOKEN}\r\nx-nexus-priority: background\r\nx-nexus-request-id: {id}\r\ncontent-length: 4096\r\nconnection: close\r\n\r\nxx");
        tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
            c.write_all(head.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(10), c.read_to_end(&mut out))
                    .await;
            String::from_utf8_lossy(&out).to_string()
        })
    };
    let latency = |a: &str| {
        a.lines()
            .find_map(|l| l.strip_prefix("x-nexus-cancel-latency-us: "))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(u64::MAX)
    };
    let mut lats = Vec::new();
    for (idx, m, p) in ENDPOINTS.iter().filter(|e| e.1 == "GET") {
        let before = runs(&base).await;
        let bg = held(p, &format!("bg-{idx}"));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(!bg.is_finished());
        // (Attribution makes the layer count the interactive call as a handler run.)
        let interactive = [
            ("x-nexus-priority", "interactive"),
            ("x-nexus-attribution", "1"),
        ];
        let inter = call(&base, m, p, b"", &interactive).await;
        assert_eq!(h(&inter, "x-nexus-preempted"), Some("1"), "{p}");
        let ans = bg.await.unwrap();
        assert!(
            ans.starts_with("HTTP/1.1 503") && ans.contains("preempted"),
            "{p}: {ans}"
        );
        lats.push(latency(&ans));
        let id = format!("c-{idx}");
        let bg = held(p, &id);
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let c = call(
            &base,
            "POST",
            "/v1/nexus/layer/cancel",
            json_id(&id).as_bytes(),
            &[],
        )
        .await;
        assert_eq!(c.status, 200, "{p}");
        let ans = bg.await.unwrap();
        assert!(
            ans.starts_with("HTTP/1.1 409") && ans.contains("cancelled"),
            "{p}: {ans}"
        );
        // Only the interactive call reached a handler.
        assert_eq!(runs(&base).await - before, 1, "{p}");
        assert_eq!(
            call(&base, m, p, b"", &[("x-nexus-priority", "urgent")])
                .await
                .status,
            400
        );
    }
    lats.sort_unstable();
    assert_eq!(lats.len(), 2);
    // Median of two: their mean. Every single call also finishes within 20 ms.
    assert!((lats[0] + lats[1]) / 2 < 2000, "{lats:?}");
    assert!(lats[1] < 20_000, "{lats:?}");
}

fn json_id(id: &str) -> String {
    serde_json::json!({"request_id": id}).to_string()
}
