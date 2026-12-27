// =============================================================================
// File: crates/nexus-runtime/tests/share_hub_lab.rs
// Purpose: CSH-10 / CSH-18 acceptance in the lab: the community hub client against a local mock (loopback only) that
//          plays a P2P-AI gateway hub (paged signed listings, mirrored CARs, publishing) and the federation master
//          (signed revocation list). The real gateway is checked by scripts/real/csh_hub_check.sh.
// Inputs:  generated prompt packages in a temporary folder; loopback TCP only.
// Security controls exercised: CWE-345 (forged listings and a tampered CAR refused), CWE-347 / CWE-294 (list signed by
//          another key and an older list refused), CWE-522 (key only to the hub, dropped with a new address, never in
//          Debug), CWE-601 (redirect not followed), CWE-636 (damaged stored list blocks), CWE-732 (owner-only file).
// Dependencies: nexus-share, axum + tokio (mock servers), ring (test signing keys).
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nexus_runtime::share_hub::{self, SettingsRequest};
use nexus_runtime::share_routes::{index_add, index_path, share_root};
use nexus_share::hub::HubSettings;
use nexus_share::index::{Index, Query as IxQuery};
use nexus_share::kinds::Kind;
use nexus_share::publish::{export_car, stage, PackOptions};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};

static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const KEY: &str = "lab-hub-key-1";

fn tmp(tag: &str) -> PathBuf {
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("share_hub_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn new_key() -> Ed25519KeyPair {
    let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap()
}

struct Pkg {
    text: String,
    cid: String,
    publisher: String,
    car: Vec<u8>,
}

/// Packs a small signed prompt package into `out`.
fn package(out: &Path, name: &str, key: &Ed25519KeyPair, mature: bool) -> Pkg {
    let src = out.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("README.md"), format!("# {name}\n")).unwrap();
    std::fs::write(src.join("prompt.md"), format!("Prompt of {name}.\n")).unwrap();
    let o = PackOptions {
        kind: Kind::parse("prompt").unwrap(),
        name: name.into(),
        version: "1.0.0".into(),
        title: format!("Title {name}"),
        summary: "Hub lab package.".into(),
        licence: "MIT".into(),
        categories: vec![],
        tags: vec![],
        readme: Some("README.md".into()),
        publisher: None,
        parent: None,
        pointer_only: false,
        source_urls: vec![],
        mature,
        apply_redaction: false,
        created_at: String::new(),
    };
    let staging = out.join("content");
    let mut s = stage(&src, &staging, &o).unwrap();
    let bytes = s.manifest.sign(key, None).unwrap();
    export_car(&staging, &s.root, &out.join("content.car")).unwrap();
    std::fs::remove_dir_all(&staging).unwrap();
    std::fs::remove_dir_all(&src).unwrap();
    std::fs::write(out.join("manifest.json"), &bytes).unwrap();
    let v = nexus_share::manifest::verify_bytes(&bytes, nexus_pq_sign::hybrid::Policy::from_env())
        .unwrap();
    Pkg {
        cid: v.manifest_cid.to_string(),
        publisher: v.publisher_key,
        text: String::from_utf8(bytes).unwrap(),
        car: std::fs::read(out.join("content.car")).unwrap(),
    }
}

/// The master's `{"list","sig"}` answer.
fn signed_list(key: &Ed25519KeyPair, issued_at: i64, cids: &[&str], publishers: &[&str]) -> String {
    let list =
        json!({"cids": cids, "issued_at": issued_at, "publishers": publishers, "v": 1}).to_string();
    let sig = key.sign(format!("NEXUS-SHARE-HUB-REVOCATIONS-V1\n{list}").as_bytes());
    json!({"list": list, "sig": hex::encode(sig)}).to_string()
}

#[derive(Default)]
struct Hub {
    /// (listed_at, manifest text)
    listings: Vec<(i64, String)>,
    cars: std::collections::HashMap<String, Vec<u8>>,
    revocations: Option<String>,
    /// The answer of `GET /v1/embodied/hub`; `None` = this hub has no commons (404).
    commons: Option<Value>,
    /// Report bodies the master received, and what it answers.
    reports: Vec<String>,
    report_answer: (u16, &'static str),
    /// Authorization headers the master saw (must stay empty).
    master_auth: usize,
    posted: Vec<String>,
    uploaded: Vec<usize>,
    pages: usize,
    admin: bool,
}
type Shared = Arc<Mutex<Hub>>;

fn authed(h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {KEY}"))
}
fn denied() -> Response {
    let e =
        json!({"error": {"message": "no", "type": "invalid_api_key", "code": "invalid_api_key"}});
    (StatusCode::UNAUTHORIZED, Json(e)).into_response()
}

async fn manifests(
    State(s): State<Shared>,
    h: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    if !authed(&h) {
        return denied();
    }
    let after: i64 = q["after"].parse().unwrap();
    let mut s = s.lock().unwrap();
    s.pages += 1;
    // Two per page, so the client has to follow the cursor.
    let data: Vec<Value> = s
        .listings
        .iter()
        .filter(|(at, _)| *at > after)
        .take(2)
        .map(|(at, m)| json!({"cid": "ignored", "listed_at": at, "manifest": m}))
        .collect();
    let next = data
        .last()
        .map_or(after, |d| d["listed_at"].as_i64().unwrap());
    Json(json!({"object": "list", "data": data, "next_after": next})).into_response()
}

async fn mock(s: Shared) -> String {
    let app = Router::new()
        .route("/v1/hub/manifests", get(manifests))
        .route(
            "/v1/embodied/hub",
            get(|State(s): State<Shared>, h: HeaderMap| async move {
                if !authed(&h) {
                    return denied();
                }
                match s.lock().unwrap().commons.clone() {
                    Some(v) => Json(v).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            "/v1/hub/listings",
            post(
                |State(s): State<Shared>, h: HeaderMap, Json(b): Json<Value>| async move {
                    if !authed(&h) {
                        return denied();
                    }
                    s.lock()
                        .unwrap()
                        .posted
                        .push(b["manifest"].as_str().unwrap().into());
                    (StatusCode::CREATED, Json(json!({"object": "hub.listing"}))).into_response()
                },
            ),
        )
        .route(
            "/v1/hub/listings/:cid/car",
            get(
                |State(s): State<Shared>, h: HeaderMap, AxPath(cid): AxPath<String>| async move {
                    if !authed(&h) {
                        return denied();
                    }
                    match s.lock().unwrap().cars.get(&cid) {
                        Some(c) => (
                            [("content-type", "application/vnd.ipld.car;version=1")],
                            c.clone(),
                        )
                            .into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            )
            .put(
                |State(s): State<Shared>, h: HeaderMap, b: Bytes| async move {
                    let mut s = s.lock().unwrap();
                    if !authed(&h) || !s.admin {
                        let e = json!({"error": {"message": "x", "code": "forbidden"}});
                        return (StatusCode::FORBIDDEN, Json(e)).into_response();
                    }
                    s.uploaded.push(b.len());
                    Json(json!({"mirrored": true})).into_response()
                },
            ),
        )
        .route(
            "/v1/hub/revocations",
            get(|State(s): State<Shared>, h: HeaderMap| async move {
                let mut s = s.lock().unwrap();
                s.master_auth += usize::from(h.contains_key("authorization"));
                match &s.revocations {
                    Some(r) => r.clone().into_response(),
                    None => StatusCode::BAD_GATEWAY.into_response(),
                }
            }),
        )
        .route(
            "/v1/hub/reports",
            post(
                |State(s): State<Shared>, h: HeaderMap, b: String| async move {
                    let mut s = s.lock().unwrap();
                    s.master_auth += usize::from(h.contains_key("authorization"));
                    assert_eq!(h["content-type"], "application/json");
                    s.reports.push(b);
                    let (code, text) = s.report_answer;
                    (StatusCode::from_u16(code).unwrap(), text).into_response()
                },
            ),
        )
        .route(
            "/moved/v1/hub/manifests",
            get(|| async { axum::response::Redirect::temporary("/v1/hub/manifests") }),
        )
        .with_state(s);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://127.0.0.1:{port}")
}

fn settings(base: &str, master: Option<&Ed25519KeyPair>) -> HubSettings {
    HubSettings {
        url: base.into(),
        access_key: KEY.into(),
        mature: false,
        revocations_url: master.map(|_| base.to_string()).unwrap_or_default(),
        revocations_key: master
            .map(|k| hex::encode(k.public_key().as_ref()))
            .unwrap_or_default(),
    }
}

fn names(sd: &Path) -> Vec<String> {
    let q = IxQuery {
        include_mature: true,
        limit: 100,
        ..Default::default()
    };
    let mut v: Vec<String> = Index::open(&index_path(sd))
        .unwrap()
        .search(&q)
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn sync_pages_verifies_and_obeys_revocations() {
    let (w, sd) = (tmp("sync"), tmp("sync_sd"));
    let (a, b, master) = (new_key(), new_key(), new_key());
    let p1 = package(&w.join("1"), "alpha", &a, false);
    let p2 = package(&w.join("2"), "beta", &a, false);
    let p3 = package(&w.join("3"), "gamma", &b, false);
    let grown = package(&w.join("4"), "grown-up", &a, true);
    let forged = p1.text.replace("Title alpha", "Title omega");
    let s: Shared = Arc::default();
    s.lock().unwrap().listings = vec![
        (10, p1.text.clone()),
        (11, forged),
        (12, p2.text.clone()),
        (13, grown.text.clone()),
        (14, p3.text.clone()),
    ];
    let base = mock(s.clone()).await;
    let h = settings(&base, Some(&master));
    share_hub::save(&sd, Some(&h)).unwrap();

    // The master is down: listings still arrive, and the person is told.
    let r = share_hub::sync(&sd, &h, Some(KEY)).await.unwrap();
    assert_eq!(
        (r["added"].clone(), r["refused"].clone()),
        (json!(3), json!(2)),
        "{r}"
    );
    assert_eq!(r["revocations_error"], "hub_refused:502");
    assert_eq!(names(&sd), ["alpha", "beta", "gamma"]);
    // The second sync starts where the first ended: one empty page.
    let before = s.lock().unwrap().pages;
    let r = share_hub::sync(&sd, &h, Some(KEY)).await.unwrap();
    assert_eq!(r["added"], 0);
    assert_eq!(s.lock().unwrap().pages, before + 1);

    // ENW-21: the hub's embodied commons scores are kept per hub and shown only on pack listings.
    assert_eq!(
        r["commons"], 0,
        "a hub without a commons is not an error: {r}"
    );
    s.lock().unwrap().commons = Some(json!({"object": "list", "data": [
        {"cid": p2.cid, "kind": "embodied-pack",
         "pack": {"score": 0.75, "ok_votes": 9, "fail_votes": 1, "warning": false}},
        {"cid": "junk", "kind": "embodied-pack", "pack": {"score": 1.0, "ok_votes": 1, "fail_votes": 0}},
    ]}));
    let r = share_hub::sync(&sd, &h, Some(KEY)).await.unwrap();
    assert_eq!(r["commons"], 1, "{r}");
    let scores = share_hub::commons_scores(&sd);
    assert_eq!(scores[&p2.cid].score, 750);
    let mut rows = json!([
        {"cid": p2.cid, "kind": "embodied-pack"},
        {"cid": p2.cid, "kind": "prompt"},
        {"cid": p1.cid, "kind": "nxdb-pack"},
    ]);
    nexus_runtime::share_routes::attach_commons(&mut rows, &scores);
    assert_eq!(rows[0]["commons"]["ok_votes"], 9);
    // SECURITY: a hub cannot put a replay score on a listing whose signed kind is not a pack (CWE-345).
    assert!(rows[1].get("commons").is_none() && rows[2].get("commons").is_none());
    // Scores of one hub are not shown once another hub is set.
    let mut other = h.clone();
    other.url = "https://other-hub.example.org".into();
    share_hub::save(&sd, Some(&other)).unwrap();
    assert!(share_hub::commons_scores(&sd).is_empty());
    share_hub::save(&sd, Some(&h)).unwrap();

    // The master revokes one item and one publisher: both listings go, and neither can come back.
    std::fs::create_dir_all(share_root(&sd).join("installed").join(&p1.cid)).unwrap();
    let now = 1_797_000_000_000;
    let list = signed_list(&master, now, &[&p1.cid], &[&p3.publisher]);
    s.lock().unwrap().revocations = Some(list);
    let r = share_hub::sync(&sd, &h, Some(KEY)).await.unwrap();
    assert_eq!(r["revoked"], 2, "{r}");
    assert_eq!(names(&sd), ["beta"]);
    assert_eq!(index_add(&sd, p1.text.as_bytes()), Err("revoked".into()));
    assert_eq!(
        share_hub::check_revoked(&sd, "x", &p3.publisher),
        Err("revoked".into())
    );
    let pkg_dir = w.join("1");
    let e = share_hub::publish(&sd, &h, Some(KEY), &pkg_dir, true).await;
    assert_eq!(e, Err("revoked".into()));
    let st = std::fs::read_to_string(share_root(&sd).join("hub-state.json")).unwrap();
    assert!(
        st.contains(&p1.cid),
        "the installed copy is remembered: {st}"
    );

    // SECURITY: an older list, and a newer one of another key, change nothing (CWE-294, CWE-347).
    s.lock().unwrap().revocations = Some(signed_list(&master, now - 1, &[], &[]));
    share_hub::sync(&sd, &h, Some(KEY)).await.unwrap();
    assert_eq!(
        share_hub::check_revoked(&sd, &p1.cid, "x"),
        Err("revoked".into())
    );
    s.lock().unwrap().revocations = Some(signed_list(&a, now + 1, &[], &[]));
    let r = share_hub::sync(&sd, &h, Some(KEY)).await.unwrap();
    assert_eq!(r["revocations_error"], "revocations_signature");
    assert_eq!(
        share_hub::check_revoked(&sd, &p1.cid, "x"),
        Err("revoked".into())
    );
    // SECURITY: the access key never went to the master (CWE-522).
    assert_eq!(s.lock().unwrap().master_auth, 0);

    // A damaged stored list blocks (CWE-636), and the next good answer heals it.
    let file = share_root(&sd).join("revocations.json");
    std::fs::write(&file, "{}").unwrap();
    assert_eq!(
        share_hub::check_revoked(&sd, "x", "y"),
        Err("revocations_unreadable".into())
    );
    s.lock().unwrap().revocations = Some(signed_list(&master, now + 2, &[&p1.cid], &[]));
    share_hub::check_revoked_fresh(&sd, "x", "y", false)
        .await
        .unwrap_or_default();
    share_hub::refresh_revocations(&sd, &h).await.unwrap();
    assert_eq!(share_hub::check_revoked(&sd, "x", "y"), Ok(()));

    // Mature listings arrive once the person asks for them: the position starts over.
    let mut m = h.clone();
    m.mature = true;
    share_hub::save(&sd, Some(&m)).unwrap();
    share_hub::sync(&sd, &m, Some(KEY)).await.unwrap();
    assert!(names(&sd).contains(&"grown-up".to_string()));
}

#[tokio::test]
async fn fetch_installs_only_what_was_signed() {
    let (w, sd) = (tmp("fetch"), tmp("fetch_sd"));
    let p = package(&w.join("1"), "alpha", &new_key(), false);
    let s: Shared = Arc::default();
    let base = mock(s.clone()).await;
    let h = settings(&base, None);
    let to = share_root(&sd).join("installed").join(&p.cid);
    let get = |key: Option<&'static str>| {
        let (h, m, to) = (h.clone(), p.text.clone().into_bytes(), to.clone());
        async move { share_hub::fetch(&h, key, m, to).await }
    };
    assert_eq!(get(Some(KEY)).await, Err("not_mirrored".into()));
    assert_eq!(get(None).await, Err("http_status:401".into()));
    let mut bad = p.car.clone();
    *bad.last_mut().unwrap() ^= 1;
    s.lock().unwrap().cars.insert(p.cid.clone(), bad);
    assert!(get(Some(KEY)).await.is_err());
    assert!(!to.exists(), "nothing is left of a tampered download");
    s.lock().unwrap().cars.insert(p.cid.clone(), p.car.clone());
    assert_eq!(get(Some(KEY)).await.unwrap()["manifest_cid"], p.cid);
    assert_eq!(
        std::fs::read_to_string(to.join("prompt.md")).unwrap(),
        "Prompt of alpha.\n"
    );
    let left = std::fs::read_dir(share_root(&sd).join("installed"))
        .unwrap()
        .count();
    assert_eq!(left, 1, "no temporary file stays");
}

#[tokio::test]
async fn publish_lists_and_uploads() {
    let (w, sd) = (tmp("pub"), tmp("pub_sd"));
    let p = package(&w.join("1"), "alpha", &new_key(), false);
    let s: Shared = Arc::default();
    let base = mock(s.clone()).await;
    let h = settings(&base, None);
    let dir = w.join("1");
    let r = share_hub::publish(&sd, &h, Some(KEY), &dir, false)
        .await
        .unwrap();
    assert_eq!(
        (r["listed"].clone(), r["mirrored"].clone()),
        (json!(true), json!(false))
    );
    assert_eq!(s.lock().unwrap().posted, std::slice::from_ref(&p.text));
    // A key without mirror rights still lists; the answer says why the files did not go up.
    let r = share_hub::publish(&sd, &h, Some(KEY), &dir, true)
        .await
        .unwrap();
    assert_eq!(r["mirror_error"], "hub_refused:403:forbidden");
    s.lock().unwrap().admin = true;
    let r = share_hub::publish(&sd, &h, Some(KEY), &dir, true)
        .await
        .unwrap();
    assert_eq!(r["mirrored"], true, "{r}");
    assert_eq!(s.lock().unwrap().uploaded, [p.car.len()]);
    let r = share_hub::publish(&sd, &h, None, &dir, false).await;
    assert_eq!(r, Err("hub_refused:401:invalid_api_key".into()));
    // SECURITY: a redirect is an error, never followed with the key (CWE-601).
    let moved = settings(&format!("{base}/moved"), None);
    let r = share_hub::sync(&sd, &moved, Some(KEY)).await;
    assert_eq!(r, Err("hub_refused:307".into()));
}

#[test]
fn settings_keep_the_key_private_and_tied_to_its_address() {
    let sd = tmp("set");
    let req = |url: &str, key: Option<&str>| SettingsRequest {
        url: url.into(),
        access_key: key.map(String::from),
        mature: false,
        revocations_url: String::new(),
        revocations_key: String::new(),
    };
    assert_eq!(share_hub::load(&sd), Ok(None));
    assert_eq!(
        share_hub::apply_settings(&sd, req("https://hub.example.org/", Some(KEY))),
        Ok(true)
    );
    let s = share_hub::load(&sd).unwrap().unwrap();
    assert_eq!(
        (s.url.as_str(), s.access_key.as_str()),
        ("https://hub.example.org", KEY)
    );
    assert!(!format!("{s:?}").contains(KEY));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(share_root(&sd).join("hub.json")).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
    }
    // Same address without a key: kept. Another address: dropped (CWE-522).
    share_hub::apply_settings(&sd, req("https://hub.example.org", None)).unwrap();
    assert_eq!(share_hub::load(&sd).unwrap().unwrap().access_key, KEY);
    share_hub::apply_settings(&sd, req("https://other.example.org", None)).unwrap();
    assert_eq!(share_hub::load(&sd).unwrap().unwrap().access_key, "");
    // A bad address changes nothing.
    let e = share_hub::apply_settings(&sd, req("http://192.168.1.9:8080", Some(KEY)));
    assert_eq!(e, Err("bad_hub_url".into()));
    assert_eq!(
        share_hub::load(&sd).unwrap().unwrap().url,
        "https://other.example.org"
    );
    // A damaged file is an error, not "no hub"; an empty address removes everything.
    std::fs::write(share_root(&sd).join("hub.json"), "{").unwrap();
    assert!(share_hub::load(&sd).is_err());
    assert!(share_hub::check_revoked(&sd, "x", "y").is_err());
    assert_eq!(share_hub::apply_settings(&sd, req("", None)), Ok(false));
    assert_eq!(share_hub::load(&sd), Ok(None));
}

/// CSH-55: a report about a known listing goes to the authority, without the hub's key; nothing else is sent.
#[tokio::test]
async fn a_report_goes_to_the_authority_only() {
    use nexus_runtime::share_report::{send, ReportRequest};
    let (w, sd) = (tmp("report"), tmp("report_sd"));
    let p = package(&w.join("1"), "alpha", &new_key(), false);
    let s: Shared = Arc::default();
    let base = mock(s.clone()).await;
    let h = settings(&base, Some(&new_key()));
    let ask = |cid: &str, reason: &str, note: &str| ReportRequest {
        cid: cid.into(),
        reason: reason.into(),
        note: note.into(),
    };
    let ok = ask(&p.cid, "malware", "It asks for my password.");
    assert_eq!(send(&sd, &h, &ok).await, Err("not_listed".into()));
    index_add(&sd, p.text.as_bytes()).unwrap();
    // Refused before anything is sent.
    let none = settings(&base, None);
    assert_eq!(send(&sd, &none, &ok).await, Err("no_authority".into()));
    for (r, code) in [
        (ask("../x", "malware", ""), "bad_cid"),
        (ask(&p.cid, "rude", ""), "bad_reason"),
        (ask(&p.cid, "other", "a\nb"), "bad_note"),
    ] {
        assert_eq!(send(&sd, &h, &r).await, Err(code.into()));
    }
    assert!(s.lock().unwrap().reports.is_empty());

    s.lock().unwrap().report_answer = (201, r#"{"counted":true,"status":"open","x":"<b>"}"#);
    let r = send(&sd, &h, &ok).await.unwrap();
    assert_eq!(
        r,
        json!({"ok": true, "cid": p.cid, "counted": true, "status": "open"})
    );
    let sent: Value = serde_json::from_str(&s.lock().unwrap().reports[0]).unwrap();
    assert_eq!(
        sent,
        json!({"cid": p.cid, "reason": "malware", "note": "It asks for my password."})
    );
    // SECURITY: the hub's access key does not go to the authority (CWE-522).
    assert_eq!(s.lock().unwrap().master_auth, 0);
    for (answer, code) in [
        ((429, r#"{"error":"source_limit"}"#), "hub_refused:429"),
        ((507, r#"{"error":"full"}"#), "hub_refused:507"),
        ((404, "no"), "hub_refused:404"),
        ((200, r#"{"counted":true}"#), "bad_report_answer"),
    ] {
        s.lock().unwrap().report_answer = answer;
        assert_eq!(send(&sd, &h, &ok).await, Err(code.into()));
    }
}
