// =============================================================================
// File: crates/nexus-runtime/tests/nti71_documents_in_catdb.rs
// Purpose: NTI-71 gate over real HTTP on loopback, with the REAL isolated converter (`nexus-docconv`, NTI-45):
//          1. `POST /v1/nexus/catdb/op {op:"teach", document, name}` converts a DOCX in the imprisoned helper and
//             teaches it; a later `context` call answers from it and cites the file name. Refusals are fixed codes:
//             catdb off (409), unknown database (404, before any parser work), unsupported name, bad base64,
//             a corrupt document, and a missing helper (503).
//          2. Site learning in the runtime follows a link to a PDF (served as application/pdf by a local test
//             site), converts it in the same helper and learns it; `context` answers from it and cites the URL.
// Inputs/Outputs: fixtures in tests/fixtures/docconv (self-written text, made by
//                 scripts/research/nti45_make_fixtures.py); a scratch models folder under CARGO_TARGET_TMPDIR;
//                 a tiny std TCP "site" on 127.0.0.1 reached only through the test-only
//                 `insecure_allow_private_hosts` exception (INSECURE — DEV ONLY). No internet.
// Security controls exercised: UNX-SR-07 (parser only in the imprisoned helper), CWE-306/NIST AC-3 deny by default,
//   CWE-400 (work refused before conversion for an unknown database), CWE-209 fixed error codes, CWE-426 (helper
//   found by absolute NEXUS_DOCCONV_BIN only).
// Dependencies: nexus_runtime, reqwest + tokio + axum + sha2 (existing dependencies). Linux x86_64 + feature
//   `docconv` only (the helper's platform, NTI-70 tracks Windows).
// =============================================================================
#![cfg(all(feature = "docconv", target_os = "linux", target_arch = "x86_64"))]

use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Removes the scratch folder when the test ends.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nti71_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(p.join("models")).unwrap();
    Scratch(p)
}

fn helper() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nexus-docconv"))
}

fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/docconv")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|_| panic!("fixture {name}"))
}

/// Serialises the tests of this binary: the "missing helper" check changes the process environment, which the
/// other test reads on every site-learning call.
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Points the runtime at the helper (call while holding [`ENV_LOCK`]).
fn use_helper() {
    std::env::set_var(nexus_runtime::doc_convert::BIN_ENV, helper());
}

fn base64_encode(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

async fn serve(models: &Path) -> String {
    let state = Arc::new(RuntimeAppState::new(models, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn call(base: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    // Loopback only: the cloud's outbound proxy must not see these requests.
    let c = nexus_tls::http_client_builder().no_proxy().build().unwrap();
    let r = match body {
        Some(b) => c
            .post(format!("{base}{path}"))
            .json(&b)
            .send()
            .await
            .unwrap(),
        None => c.get(format!("{base}{path}")).send().await.unwrap(),
    };
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

async fn op(base: &str, body: Value) -> (u16, Value) {
    call(base, "/v1/nexus/catdb/op", Some(body)).await
}

/// NTI-71 gate part 1: a taught DOCX answers with a citation.
#[tokio::test]
async fn taught_docx_answers_with_a_citation() {
    let _env = ENV_LOCK.lock().await;
    use_helper();
    let s = scratch("teach");
    let models = s.0.join("models");
    let base = serve(&models).await;
    let docx = fixture("report.docx");
    let teach = json!({"op": "teach", "db": "notes", "category": "garden", "name": "report.docx",
        "document": base64_encode(&docx)});

    // Deny by default: catdb off refuses before any conversion.
    let (st, v) = op(&base, teach.clone()).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (409, Some("catdb_disabled")),
        "{v}"
    );
    let (st, _) = call(
        &base,
        "/v1/nexus/catdb/config",
        Some(json!({"enabled": true, "auto_bound": false})),
    )
    .await;
    assert_eq!(st, 200);
    // An unknown database is refused before the helper runs.
    let (st, v) = op(&base, teach.clone()).await;
    assert_eq!((st, v["error"].as_str()), (404, Some("not_found")), "{v}");
    let (st, v) = op(&base, json!({"op": "create", "db": "notes"})).await;
    assert_eq!(st, 200, "{v}");

    // The real conversion: provenance says which converter ran on which bytes.
    let (st, v) = op(&base, teach.clone()).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["source"], "report.docx", "{v}");
    assert_eq!(v["format"], "docx", "{v}");
    assert_eq!(v["converter"], "anydoc-0.2.5-nexus-1", "{v}");
    assert_eq!(
        v["input_sha256"].as_str().unwrap(),
        hex::encode(Sha256::digest(&docx)),
        "{v}"
    );
    assert!(v["passages"].as_u64().unwrap() >= 1, "{v}");
    assert_eq!(v["new"], 1, "one new passage: {v}");
    // Teaching the same file again adds nothing new.
    let (st, v2) = op(&base, teach.clone()).await;
    assert_eq!(st, 200, "{v2}");
    assert_eq!(v2["new"], 0, "{v2}");

    // The citation: the answer comes from the document and names it.
    let (st, ctx) = op(
        &base,
        json!({"op": "context", "db": "notes", "prompt": "how many active members did the garden cooperative have"}),
    )
    .await;
    assert_eq!(st, 200, "{ctx}");
    let text = ctx.to_string();
    assert!(text.contains("forty two active members"), "{text}");
    assert!(text.contains("report.docx"), "citation missing: {text}");

    // Refusals are fixed codes.
    let mut bad = teach.clone();
    bad["name"] = json!("setup.exe");
    let (st, v) = op(&base, bad).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (400, Some("unsupported_format")),
        "{v}"
    );
    let mut bad = teach.clone();
    bad["document"] = json!("%%% not base64 %%%");
    let (st, v) = op(&base, bad).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (400, Some("bad_document")),
        "{v}"
    );
    let mut bad = teach.clone();
    bad["document"] = json!(base64_encode(b"PK\x03\x04 this is not a real office file"));
    let (st, v) = op(&base, bad).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (400, Some("document_not_converted")),
        "{v}"
    );
    // A text teach is unchanged.
    let (st, v) = op(
        &base,
        json!({"op": "teach", "db": "notes", "category": "garden", "text": "Plain notes still work.", "source": "desk"}),
    )
    .await;
    assert_eq!(st, 200, "{v}");

    // No helper: 503, never an in-process parse. A relative path is ignored (CWE-426), like a missing file.
    std::env::set_var(nexus_runtime::doc_convert::BIN_ENV, "nexus-docconv");
    let mut fresh = teach.clone();
    fresh["name"] = json!("other.docx");
    let (st, v) = op(&base, fresh).await;
    use_helper();
    // The test binary itself sits next to no `nexus-docconv` (target/debug/deps), so nothing else is found.
    assert_eq!(
        (st, v["error"].as_str()),
        (503, Some("docconv_unavailable")),
        "{v}"
    );
}

/// A site with one HTML page linking a PDF served as application/pdf.
fn start_site(pdf: Vec<u8>) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/");
            let (status, ctype, body): (&str, &str, Vec<u8>) = match path {
                "/robots.txt" => ("200 OK", "text/plain", b"User-agent: *\nAllow: /\n".to_vec()),
                "/kb/" => (
                    "200 OK",
                    "text/html",
                    b"<title>Glaciers</title><p>Glaciers carve valleys by abrasion.</p><a href=\"report.pdf\">Report</a>"
                        .to_vec(),
                ),
                "/kb/report.pdf" => ("200 OK", "application/pdf", pdf.clone()),
                _ => ("404 Not Found", "text/plain", Vec::new()),
            };
            let mut v = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            v.extend_from_slice(&body);
            let _ = s.write_all(&v);
        }
    });
    port
}

/// NTI-71 gate part 2: a crawled PDF is learned (and cited by its URL).
#[tokio::test]
async fn crawled_pdf_is_learned_in_the_runtime() {
    let _env = ENV_LOCK.lock().await;
    use_helper();
    let s = scratch("crawl");
    let models = s.0.join("models");
    let port = start_site(fixture("report.pdf"));
    let base = serve(&models).await;
    let (st, _) = call(
        &base,
        "/v1/nexus/catdb/config",
        Some(json!({"enabled": true, "auto_bound": false})),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = call(
        &base,
        "/v1/nexus/offline",
        Some(json!({"offline_mode": false, "allow_lan_p2p": false})),
    )
    .await;
    assert_eq!(st, 200);
    // SECURITY-WARNING: INSECURE — DEV ONLY. The exact loopback exception lets the runtime reach the test site.
    let cfg = json!({"enabled": true, "https_only": false, "allowed_ports": [port],
        "insecure_allow_private_hosts": ["127.0.0.1"], "min_host_delay_ms": 1000});
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/config", Some(cfg)).await;
    assert_eq!(st, 200, "{v}");
    let learn = json!({"op": "learn", "learn": {
        "url": format!("http://127.0.0.1:{port}/kb/"), "requested_by": "tester", "catdb": "kb"}});
    let (st, v) = call(&base, "/v1/nexus/catdb/sites/op", Some(learn)).await;
    assert_eq!((st, v["outcome"].as_str()), (200, Some("accepted")), "{v}");

    // robots.txt, sitemap.xml (404), the page, then the PDF: one request per host delay.
    let mut learned = 0;
    for _ in 0..12 {
        let (_, r) = call(
            &base,
            "/v1/nexus/catdb/sites/op",
            Some(json!({"op": "tick"})),
        )
        .await;
        learned += r["learned"].as_u64().unwrap_or(0);
        if learned >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    assert_eq!(learned, 2, "page + PDF learned");

    let url = format!("http://127.0.0.1:{port}/kb/report.pdf");
    let (st, ctx) = op(
        &base,
        json!({"op": "context", "db": "kb", "prompt": "how many active members did the garden cooperative have"}),
    )
    .await;
    assert_eq!(st, 200, "{ctx}");
    let text = ctx.to_string();
    assert!(text.contains("forty two active members"), "{text}");
    assert!(text.contains(&url), "citation missing: {text}");
}
