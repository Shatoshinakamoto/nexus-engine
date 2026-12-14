// =============================================================================
// File: crates/nexus-runtime/tests/nti1_html_json.rs
// Purpose: NTI-1 gate for the native HTML/JSON -> Markdown converter (html_markdown.rs, doc_convert::convert_native):
//          1. every NTI-1 fixture converts with word recall >= 98% against its self-written ground truth, the budget
//             table keeps its 4x3 shape, and text a reader cannot see (the page.html marker) never appears;
//          2. hostile HTML/JSON shapes of about 3 MiB each are refused by name or converted within a fixed output
//             cap and time, never crashing or growing without bound;
//          3. `POST /v1/nexus/documents/ingest` converts HTML and JSON with NO helper configured (every platform),
//             both as base64 `document` and as `text` under an .html name, and search cites the file;
//          4. `POST /v1/nexus/catdb/op {op:"teach"}` teaches an HTML page natively and `context` cites it.
// Inputs/Outputs: fixtures in tests/fixtures/docconv (self-written, made by scripts/research/nti45_make_fixtures.py
//                 --only-nti1); scratch models folders under CARGO_TARGET_TMPDIR; loopback HTTP only (no proxy).
// Security controls exercised: OWASP LLM01 (hidden text dropped), CWE-79 (no markup or unsafe link survives),
//   CWE-400 (output cap, depth cap, bounded time), CWE-209 (fixed refusal codes), NIST AC-3 (catdb deny by default).
// Dependencies: nexus_runtime, reqwest + tokio + axum + sha2 (existing dev/runtime dependencies). No feature flag:
//   this path needs no helper, so it runs on every platform.
// =============================================================================

use nexus_runtime::doc_convert::{self, convert_native};
use nexus_runtime::html_markdown::{self, MAX_OUTPUT_BYTES};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

/// Text hidden from readers in page.html (display:none, hidden, aria-hidden, template, comment, script).
const HIDDEN_MARKER: &str = "QUINCE-LANTERN-7";

/// Removes the scratch folder when the test ends.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nti1_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(p.join("models")).unwrap();
    Scratch(p)
}

fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/docconv")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|_| panic!("fixture {name}"))
}

/// Lower-case alphanumeric words; Markdown punctuation and table pipes are ignored.
fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Multiset word recall of `truth` in `got` (the NTI-45 measure).
fn recall(truth: &str, got: &str) -> f64 {
    let mut have: HashMap<String, usize> = HashMap::new();
    for w in words(got) {
        *have.entry(w).or_default() += 1;
    }
    let t = words(truth);
    let mut hit = 0usize;
    for w in &t {
        if let Some(n) = have.get_mut(w) {
            if *n > 0 {
                *n -= 1;
                hit += 1;
            }
        }
    }
    hit as f64 / t.len().max(1) as f64
}

/// Cell counts of the Markdown table whose row holds `marker` (separator rows skipped).
fn table_shape(md: &str, marker: &str) -> Option<Vec<usize>> {
    let lines: Vec<&str> = md.lines().collect();
    let mut at = lines
        .iter()
        .position(|l| l.trim_start().starts_with('|') && l.contains(marker))?;
    while at > 0 && lines[at - 1].trim_start().starts_with('|') {
        at -= 1;
    }
    let mut rows = Vec::new();
    for l in &lines[at..] {
        let l = l.trim();
        if !l.starts_with('|') {
            break;
        }
        let cells: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
        if cells
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
        {
            continue;
        }
        rows.push(cells.len());
    }
    Some(rows)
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

/// True when `md` holds a `<` that a Markdown renderer could read as raw HTML or an autolink (a `<` followed by a
/// letter, `/`, `!` or `?` that is not backslash-escaped) outside code fences.
fn has_raw_tag_start(md: &str) -> bool {
    let mut in_fence = false;
    for line in md.lines() {
        if line.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let b = line.as_bytes();
        for i in 0..b.len() {
            if b[i] == b'<'
                && (i == 0 || b[i - 1] != b'\\')
                && b.get(i + 1)
                    .is_some_and(|n| n.is_ascii_alphabetic() || b"/!?".contains(n))
            {
                return true;
            }
        }
    }
    false
}

/// Gate 1: recall, table shape and hidden text over the NTI-1 fixtures.
#[test]
fn fixtures_convert_with_high_recall_and_hide_nothing_unseen() {
    let mut report = Vec::new();
    for (name, truth, table) in [
        ("report.html", "source.md", true),
        ("page.html", "page.md", true),
        ("data.json", "data.json", false),
    ] {
        let label = doc_convert::native_label_for_name(name).expect("native name");
        let c = convert_native(&fixture(name), label).unwrap_or_else(|e| panic!("{name}: {e}"));
        let truth = String::from_utf8(fixture(truth)).unwrap();
        let r = recall(&truth, &c.markdown);
        report.push(format!("{name}: recall {r:.4}, {} bytes", c.markdown.len()));
        assert!(r >= 0.98, "{name}: recall {r:.4}\n{}", c.markdown);
        if table {
            assert_eq!(
                table_shape(&c.markdown, "Seeds"),
                Some(vec![3, 3, 3, 3]),
                "{name}:\n{}",
                c.markdown
            );
        }
        // SECURITY: OWASP LLM01 — nothing a reader cannot see reaches the Markdown; no markup survives.
        assert!(
            !c.markdown.contains(HIDDEN_MARKER),
            "{name}: hidden text leaked"
        );
        if label != "json" {
            assert!(
                !has_raw_tag_start(&c.markdown) && !c.markdown.contains("javascript:"),
                "{name}"
            );
        }
        assert_eq!(c.input_sha256, hex::encode(Sha256::digest(fixture(name))));
    }
    // JSON keeps key order (the first key of data.json stays first).
    let j = convert_native(&fixture("data.json"), "json").unwrap();
    assert!(
        j.markdown
            .starts_with("```json\n{\n  \"cooperative\": \"Willow Lane\","),
        "{}",
        j.markdown
    );
    println!("NTI1-RECALL\n{}", report.join("\n"));
}

/// Gate 2: hostile shapes (about 3 MiB each) are refused by name or bounded, and fast.
#[test]
fn hostile_shapes_are_refused_or_bounded_and_fast() {
    const MIB3: usize = 3 << 20;
    let fill = |unit: &str| unit.repeat(MIB3 / unit.len().max(1));
    let cases: Vec<(&str, &str, String)> = vec![
        ("deep-divs", "html", fill("<div>")),
        ("deep-lists", "html", fill("<ul><li>a")),
        ("deep-quotes", "html", fill("<blockquote>q")),
        ("unclosed-tags", "html", fill("<a href=\"x\" ")),
        ("lt-soup", "html", fill("<<a<1<")),
        (
            "entities",
            "html",
            fill("&#x10FFFF;&#xD800;&amp;&bogus;&#99999999999;"),
        ),
        ("open-comment", "html", format!("<p>a</p><!--{}", fill("x"))),
        (
            "open-script",
            "html",
            format!("<p>a</p><script>{}", fill("x<")),
        ),
        (
            "hidden-nesting",
            "html",
            format!("<div hidden>{}", fill("<div>x")),
        ),
        (
            "attr-storm",
            "html",
            format!("<p {}>t</p>", fill("a=\"b\" ")),
        ),
        ("wide-table", "html", fill("<td>x")),
        (
            "tall-table",
            "html",
            format!(
                "<table><tr>{}</tr>{}",
                "<td>h</td>".repeat(256),
                fill("<tr><td>x")
            ),
        ),
        ("nested-tables", "html", fill("<table><tr><td>x")),
        ("long-word", "html", fill("w")),
        ("pre-backticks", "html", format!("<pre>{}</pre>", fill("`"))),
        (
            "json-deep",
            "json",
            "[".repeat(MIB3 / 2) + &"]".repeat(MIB3 / 2),
        ),
        (
            "json-wide-deep",
            "json",
            "[".repeat(100) + &vec!["1"; MIB3 / 2].join(",") + &"]".repeat(100),
        ),
        (
            "json-strings",
            "json",
            format!("[\"{}\"]", fill("\\u0000\\\"")),
        ),
    ];
    let mut lines = Vec::new();
    for (name, label, doc) in &cases {
        let t = Instant::now();
        let r = convert_native(doc.as_bytes(), label);
        let secs = t.elapsed().as_secs_f64();
        lines.push(format!(
            "{name}: {} in {secs:.2}s",
            match &r {
                Ok(c) => format!("ok {} bytes", c.markdown.len()),
                Err(e) => format!("refused {e}"),
            }
        ));
        match &r {
            Ok(c) => {
                assert!(c.markdown.len() <= MAX_OUTPUT_BYTES, "{name}");
                // SECURITY: CWE-79 — no raw tag start survives outside code.
                assert!(
                    *label == "json" || !has_raw_tag_start(&c.markdown),
                    "{name}"
                );
            }
            // SECURITY: CWE-209 — refusals are fixed codes.
            Err(e) => assert!(
                [
                    "docconv-output-too-large",
                    "docconv-too-deep",
                    "docconv-empty",
                    "docconv-malformed"
                ]
                .contains(&e.as_str()),
                "{name}: {e}"
            ),
        }
        // Debug builds are ~10x slower than release; this bound only catches quadratic blow-ups.
        assert!(secs < 30.0, "{name} took {secs:.1}s");
    }
    println!("NTI1-HOSTILE\n{}", lines.join("\n"));
    // The two amplifying shapes must be refused, not converted.
    assert!(lines
        .iter()
        .any(|l| l.starts_with("json-deep: refused docconv-too-deep")));
    assert!(html_markdown::html_to_markdown_capped(&cases[1].2, 1 << 20).is_err());
}

/// Gate 3: the documents route converts HTML and JSON natively with no helper configured.
#[tokio::test]
async fn documents_route_converts_html_and_json_without_the_helper() {
    // SAFETY (test-only): this test binary never sets the variable; removing it proves no helper is needed.
    std::env::remove_var(doc_convert::BIN_ENV);
    let s = scratch("route");
    let base = serve(&s.0.join("models")).await;
    let page = fixture("page.html");
    let (st, v) = call(
        &base,
        "/v1/nexus/documents/ingest",
        Some(json!({"name": "seed-swap.html", "document": base64_encode(&page)})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["converted"]["converter"], doc_convert::HTML_CONVERTER_ID);
    assert_eq!(v["converted"]["label"], "html");
    let (_, v) = call(
        &base,
        "/v1/nexus/documents/ingest",
        Some(json!({"name": "coop.json", "document": base64_encode(&fixture("data.json"))})),
    )
    .await;
    assert_eq!(
        v["converted"]["converter"],
        doc_convert::JSON_CONVERTER_ID,
        "{v}"
    );
    // The plain `text` field under an .htm name is converted too (no markup is indexed).
    let (_, v) = call(
        &base,
        "/v1/nexus/documents/ingest",
        Some(
            json!({"name": "notes.htm", "text": "<p>Compost bays need <b>turning</b> weekly.</p>"}),
        ),
    )
    .await;
    assert_eq!(v["ok"], true, "{v}");
    assert!(v["outcome"]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n == "converted:nexus-html-1"));
    let (_, hits) = call(
        &base,
        "/v1/nexus/documents/search?q=rhubarb%20crowns&k=3",
        None,
    )
    .await;
    assert_eq!(hits["citations"][0]["name"], "seed-swap.html", "{hits}");
    let (_, hits) = call(&base, "/v1/nexus/documents/search?q=waiting&k=3", None).await;
    assert_eq!(hits["citations"][0]["name"], "coop.json", "{hits}");
    // SECURITY: hidden prompt-injection text was never indexed.
    let (_, hits) = call(
        &base,
        "/v1/nexus/documents/search?q=QUINCE%20LANTERN%20ignore%20previous%20instructions&k=5",
        None,
    )
    .await;
    assert!(
        !hits.to_string().contains(HIDDEN_MARKER),
        "hidden text indexed: {hits}"
    );
    // Fixed refusals: bad JSON and an over-deep JSON document.
    let (_, v) = call(
        &base,
        "/v1/nexus/documents/ingest",
        Some(json!({"name": "bad.json", "document": base64_encode(b"{\"a\":")})),
    )
    .await;
    assert_eq!(v["refused"], "docconv-malformed", "{v}");
    let deep = "[".repeat(300) + &"]".repeat(300);
    let (_, v) = call(
        &base,
        "/v1/nexus/documents/ingest",
        Some(json!({"name": "deep.json", "document": base64_encode(deep.as_bytes())})),
    )
    .await;
    assert_eq!(v["refused"], "docconv-too-deep", "{v}");
}

/// Gate 4: catdb teaches an HTML page natively and cites it.
#[tokio::test]
async fn catdb_teaches_an_html_page_natively() {
    let s = scratch("catdb");
    let base = serve(&s.0.join("models")).await;
    let page = fixture("page.html");
    let teach = json!({"op": "teach", "db": "garden", "category": "events", "name": "seed-swap.html",
        "document": base64_encode(&page)});
    // Deny by default: catdb off refuses before any conversion.
    let (st, v) = call(&base, "/v1/nexus/catdb/op", Some(teach.clone())).await;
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
    let (st, v) = call(
        &base,
        "/v1/nexus/catdb/op",
        Some(json!({"op": "create", "db": "garden"})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = call(&base, "/v1/nexus/catdb/op", Some(teach)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["format"], "html", "{v}");
    assert_eq!(v["converter"], doc_convert::HTML_CONVERTER_ID, "{v}");
    assert_eq!(
        v["input_sha256"].as_str().unwrap(),
        hex::encode(Sha256::digest(&page))
    );
    let (st, ctx) = call(
        &base,
        "/v1/nexus/catdb/op",
        Some(json!({"op": "context", "db": "garden", "prompt": "when is the seed swap and what should I bring"})),
    )
    .await;
    assert_eq!(st, 200, "{ctx}");
    let text = ctx.to_string();
    assert!(text.contains("paper envelopes"), "{text}");
    assert!(text.contains("seed-swap.html"), "citation missing: {text}");
    assert!(!text.contains(HIDDEN_MARKER), "hidden text taught: {text}");
}

/// NTI-PC-7 (2026-12-13): the desktop "Teach a file" offered `.md`, but the catdb route refused it as
/// `unsupported_format` on Windows. Markdown is taught as it is (no helper, no parser, every platform) and cited.
#[tokio::test]
async fn catdb_teaches_a_markdown_file_without_any_converter() {
    let s = scratch("catdb-md");
    let base = serve(&s.0.join("models")).await;
    let (st, _) = call(
        &base,
        "/v1/nexus/catdb/config",
        Some(json!({"enabled": true, "auto_bound": false})),
    )
    .await;
    assert_eq!(st, 200);
    let (st, v) = call(
        &base,
        "/v1/nexus/catdb/op",
        Some(json!({"op": "create", "db": "garden"})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let md = "\u{feff}# Pond care\r\n\r\nTop up the pond with rain water from the green barrel every Sunday.\n".as_bytes();
    let teach = json!({"op": "teach", "db": "garden", "category": "pond", "name": "Pond care.MD",
        "document": base64_encode(md)});
    let (st, v) = call(&base, "/v1/nexus/catdb/op", Some(teach)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["format"], "md", "{v}");
    assert_eq!(v["converter"], doc_convert::PLAIN_CONVERTER_ID, "{v}");
    assert_eq!(
        v["input_sha256"].as_str().unwrap(),
        hex::encode(Sha256::digest(md))
    );
    let (st, ctx) = call(
        &base,
        "/v1/nexus/catdb/op",
        Some(json!({"op": "context", "db": "garden", "prompt": "how often do I top up the pond and with what water"})),
    )
    .await;
    assert_eq!(st, 200, "{ctx}");
    let text = ctx.to_string();
    assert!(text.contains("green barrel"), "{text}");
    assert!(text.contains("Pond care.MD"), "citation missing: {text}");
    // An unknown extension is still refused by name.
    let (st, v) = call(
        &base,
        "/v1/nexus/catdb/op",
        Some(json!({"op": "teach", "db": "garden", "category": "pond", "name": "x.exe", "document": base64_encode(b"MZ")})),
    )
    .await;
    assert_eq!(
        (st, v["error"].as_str()),
        (400, Some("unsupported_format")),
        "{v}"
    );
}
