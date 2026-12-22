// =============================================================================
// File: crates/nexus-runtime/tests/share_ipfs_lab.rs
// Purpose: CSH-20 / CSH-21 acceptance in the lab: the optional IPFS client against a local mock (loopback only)
//          that plays a Delegated Routing V1 router, two trustless gateways (one sends a tampered CAR, one an
//          honest CAR), an IPFS Pinning Service and a Kubo RPC. The fetch must refuse the tampered CAR, install
//          from the honest gateway after full verification, and the pin must send the token only to the pinning
//          service and the CAR to Kubo; pointer-only packages are never pinned.
// Inputs:  generated prompt files in a temporary folder; loopback TCP only.
// Security controls exercised: CWE-345 (tampered CAR refused, install re-verifies), CWE-918 (routing answers with
//          IP literals ignored; only configured loopback/https bases used), CWE-522 (Bearer token only to the
//          pinning service), CSH-22 licence rule (pointer-only never pinned).
// Dependencies: nexus-share, axum + tokio (mock servers), ring (test signing key).
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::Path as AxPath;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use nexus_runtime::share_ipfs;
use nexus_share::ipfs::IpfsConfig;
use nexus_share::kinds::Kind;
use nexus_share::publish::{export_car, stage, PackOptions};
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn tmp(tag: &str) -> PathBuf {
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("share_ipfs_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Packs a small prompt package into `out`; returns (manifest bytes, root CID text).
fn package(src: &Path, out: &Path, pointer_only: bool) -> (Vec<u8>, String) {
    std::fs::create_dir_all(src).unwrap();
    std::fs::write(src.join("README.md"), "# IPFS lab prompt\n").unwrap();
    // Two files of 150 KB (prompt files are capped per file); several 256 KiB-leaf blocks in the CAR.
    for i in 0..2u32 {
        let text: String = (0..150_000u32)
            .map(|j| char::from(b'a' + ((j.wrapping_mul(2_654_435_761) ^ i) % 26) as u8))
            .collect();
        std::fs::write(src.join(format!("prompt{i}.md")), text).unwrap();
    }
    let o = PackOptions {
        kind: Kind::parse("prompt").unwrap(),
        name: "ipfs-lab".into(),
        version: "1.0.0".into(),
        title: "IPFS lab".into(),
        summary: "IPFS lab package.".into(),
        licence: "MIT".into(),
        categories: vec![],
        tags: vec![],
        readme: Some("README.md".into()),
        publisher: None,
        parent: None,
        pointer_only,
        source_urls: if pointer_only {
            vec!["https://example.org/x".into()]
        } else {
            vec![]
        },
        mature: false,
        apply_redaction: false,
        created_at: String::new(),
    };
    std::fs::create_dir_all(out).unwrap();
    let staging = out.join("content");
    let mut s = stage(src, &staging, &o).unwrap();
    let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap();
    let bytes = s.manifest.sign(&key, None).unwrap();
    export_car(&staging, &s.root, &out.join("content.car")).unwrap();
    std::fs::remove_dir_all(&staging).unwrap();
    std::fs::write(out.join("manifest.json"), &bytes).unwrap();
    (bytes, s.root.to_string())
}

#[derive(Default)]
struct Seen {
    routed: usize,
    bad: usize,
    good: usize,
    pin_auth: Vec<String>,
    pin_body: Vec<String>,
    kubo_import_bytes: usize,
    kubo_provide: Vec<String>,
}

/// Starts the mock on 127.0.0.1; returns its base URL.
async fn mock(car: Vec<u8>, seen: Arc<Mutex<Seen>>) -> String {
    let car = Arc::new(car);
    let (s1, s2, s3, s4, s5, s6) = (
        seen.clone(),
        seen.clone(),
        seen.clone(),
        seen.clone(),
        seen.clone(),
        seen.clone(),
    );
    let (c1, c2) = (car.clone(), car.clone());
    let app = Router::new()
        .route(
            "/routing/v1/providers/:cid",
            get(move |AxPath(_cid): AxPath<String>| async move {
                s1.lock().unwrap().routed += 1;
                // One IP-literal gateway (must be ignored) and one DNS name (unreachable in the lab; tried last).
                (
                    [("content-type", "application/json")],
                    r#"{"Providers":[{"Schema":"peer","ID":"x","Protocols":["transport-ipfs-gateway-http"],
                       "Addrs":["/ip4/10.1.2.3/tcp/443/https","/dns4/gw.invalid.example/tcp/443/https"]}]}"#,
                )
            }),
        )
        .route(
            "/bad/ipfs/:cid",
            get(move |AxPath(_cid): AxPath<String>| async move {
                s2.lock().unwrap().bad += 1;
                let mut b = (*c1).clone();
                let l = b.len();
                b[l - 1] ^= 1; // tampered last block byte
                ([("content-type", "application/vnd.ipld.car; version=1")], b)
            }),
        )
        .route(
            "/html/ipfs/:cid",
            get(|| async { ([("content-type", "text/html")], "<html>not a car</html>") }),
        )
        .route(
            "/good/ipfs/:cid",
            get(move |AxPath(_cid): AxPath<String>| async move {
                s3.lock().unwrap().good += 1;
                ([("content-type", "application/vnd.ipld.car; version=1")], (*c2).clone())
            }),
        )
        .route(
            "/pins",
            post(move |h: HeaderMap, body: Bytes| async move {
                let mut s = s4.lock().unwrap();
                s.pin_auth.push(
                    h.get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string(),
                );
                s.pin_body.push(String::from_utf8_lossy(&body).into_owned());
                (
                    StatusCode::ACCEPTED,
                    [("content-type", "application/json")],
                    r#"{"requestid":"req-1","status":"queued","created":"2026-12-22T00:00:00Z","pin":{},"delegates":[]}"#,
                )
                    .into_response()
            }),
        )
        .route(
            "/api/v0/dag/import",
            post(move |h: HeaderMap, body: Bytes| async move {
                let mut s = s5.lock().unwrap();
                if h.get("authorization").is_some() {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                s.kubo_import_bytes = body.len();
                StatusCode::OK.into_response()
            }),
        )
        .route(
            "/api/v0/routing/provide",
            post(move |q: axum::extract::RawQuery| async move {
                s6.lock().unwrap().kubo_provide.push(q.0.unwrap_or_default());
                StatusCode::OK
            }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l, app).await.unwrap();
    });
    format!("http://127.0.0.1:{}", addr.port())
}

fn cfg(base: &str, gateways: &[&str]) -> IpfsConfig {
    IpfsConfig {
        enabled: true,
        routers: vec![base.to_string()],
        gateways: gateways.iter().map(|g| format!("{base}{g}")).collect(),
        kubo_rpc: Some(base.to_string()),
        pinning_url: Some(base.to_string()),
    }
}

#[tokio::test]
async fn fetch_refuses_tampered_car_then_installs_from_honest_gateway() {
    let w = tmp("fetch");
    let (mbytes, root) = package(&w.join("src"), &w.join("pkg"), false);
    let car = std::fs::read(w.join("pkg/content.car")).unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let base = mock(car, seen.clone()).await;
    let policy = nexus_pq_sign::hybrid::Policy::from_env();

    let to = w.join("installed").join("x");
    let v = share_ipfs::fetch_package(
        &cfg(&base, &["/html", "/bad", "/good"]),
        mbytes.clone(),
        to.clone(),
        policy,
    )
    .await
    .unwrap();
    assert_eq!(v["root_cid"], root);
    assert_eq!(v["gateway"], format!("{base}/good"));
    assert!(to.join("prompt0.md").is_file());
    {
        // Scoped so the guard is released before the next `.await` (CWE-667; clippy::await_holding_lock).
        let s = seen.lock().unwrap();
        assert_eq!((s.routed, s.bad, s.good), (1, 1, 1));
    }
    // No temporary CAR is left behind.
    let left: Vec<_> = std::fs::read_dir(w.join("installed"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".car"))
        .collect();
    assert!(left.is_empty());

    // Only tampered / wrong answers: nothing installed, a clear error. The routing-found DNS gateway is
    // unreachable in the lab and the IP literal one is never tried.
    let to2 = w.join("installed").join("y");
    let e = share_ipfs::fetch_package(&cfg(&base, &["/bad", "/html"]), mbytes, to2.clone(), policy)
        .await
        .unwrap_err();
    assert!(e.starts_with("ipfs_fetch_failed:"), "{e}");
    assert!(!to2.exists());
}

#[tokio::test]
async fn pin_sends_token_to_pinning_service_and_car_to_kubo() {
    let w = tmp("pin");
    let (_m, root) = package(&w.join("src"), &w.join("pkg"), false);
    let car_len = std::fs::metadata(w.join("pkg/content.car")).unwrap().len() as usize;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let base = mock(Vec::new(), seen.clone()).await;
    let c = cfg(&base, &[]);

    let v = share_ipfs::pin_package(&c, &w.join("pkg"), Some("lab-token".into()))
        .await
        .unwrap();
    assert_eq!(v["pinning"]["requestid"], "req-1");
    assert_eq!(v["kubo"]["imported"], true);
    {
        // Scoped so the guard is released before the next `.await` (CWE-667; clippy::await_holding_lock).
        let s = seen.lock().unwrap();
        assert_eq!(s.pin_auth, vec!["Bearer lab-token"]);
        assert!(s.pin_body[0].contains(&root) && s.pin_body[0].contains("ipfs-lab-1.0.0"));
        assert!(
            s.kubo_import_bytes > car_len,
            "multipart body carries the CAR"
        );
        assert!(s.kubo_provide[0].contains(&format!("arg={root}")));
    }

    // A pinning service without a token is refused before any request.
    assert_eq!(
        share_ipfs::pin_package(&c, &w.join("pkg"), None)
            .await
            .unwrap_err(),
        "pinning_token_missing"
    );
    // Pointer-only packages are never pinned (licence rule CSH-22).
    let (_m2, _r2) = package(&w.join("src2"), &w.join("pkg2"), true);
    assert_eq!(
        share_ipfs::pin_package(&c, &w.join("pkg2"), Some("t".into()))
            .await
            .unwrap_err(),
        "pointer_only"
    );
    // No target configured.
    let none = IpfsConfig {
        kubo_rpc: None,
        pinning_url: None,
        ..c
    };
    assert_eq!(
        share_ipfs::pin_package(&none, &w.join("pkg"), None)
            .await
            .unwrap_err(),
        "no_pin_target"
    );
}

/// Live check (plan sec 14 "optional IPFS"): Delegated Routing V1 on the public router finds HTTP trustless
/// gateways for a well-known CID, and one of them returns a CAR that verifies locally (every block hash, root).
/// Needs internet; run with `--ignored`.
#[tokio::test]
#[ignore = "live public IPFS (network); run with --ignored"]
async fn live_routing_and_trustless_car() {
    use nexus_share::ipfs;
    // The IPFS project's long-lived example folder.
    const CID: &str = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
    let c = share_ipfs::client().unwrap();
    let url = ipfs::providers_url(ipfs::DEFAULT_ROUTER, CID).unwrap();
    let b = share_ipfs::get_bounded(&c, &url, "application/json", ipfs::MAX_ROUTING_BYTES)
        .await
        .unwrap();
    let found = ipfs::parse_providers(&b).unwrap();
    println!("routing found {} https gateways", found.len());
    let cfg = IpfsConfig::from_vars(&|_| None).unwrap();
    let w = tmp("live");
    let mut ok = None;
    for (i, g) in ipfs::gateways_to_try(&cfg, &found)
        .iter()
        .take(8)
        .enumerate()
    {
        let dst = w.join(format!("{i}.car"));
        let got =
            share_ipfs::download_car(&c, &ipfs::car_url(g, CID).unwrap(), 64 << 20, &dst).await;
        println!("{g}: {got:?}");
        if got.is_err() {
            continue;
        }
        let f = std::fs::File::open(&dst).unwrap();
        let lim = nexus_share::car::ReadLimits {
            max_total_bytes: 64 << 20,
            max_blocks: 100_000,
        };
        match nexus_share::car::read_car(f, lim) {
            Ok((root, store)) if root.to_string() == CID => {
                ok = Some((g.clone(), store.len()));
                break;
            }
            other => println!(
                "  verify: {:?}",
                other.map(|(r, s)| (r.to_string(), s.len()))
            ),
        }
    }
    let (g, n) = ok.expect("no gateway returned a verifying CAR");
    println!("verified {n} blocks from {g}");
}
