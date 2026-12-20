// =============================================================================
// File: crates/nexus-runtime/tests/nti45_docconv.rs
// Purpose: NTI-45 acceptance tests for the isolated document converter (`nexus-docconv`, doc_convert.rs):
//          recall against a known text for every fixture format, tables keep their cell count, the helper is
//          imprisoned, its argv is fixed, hostile documents (zip bombs, deep XML, entity expansion, external
//          entities) are refused or harmless, a seeded mutation fuzz never crashes or hangs the helper, the person
//          CLI never overwrites a file, and the documents route converts a DOCX end to end.
// Inputs:  fixtures in tests/fixtures/docconv (made by scripts/research/nti45_make_fixtures.py, self-written text).
// Security: the hostile fixtures are only ever parsed inside the imprisoned helper; the route test talks to a
//          loopback server with proxies disabled. The fuzz PRNG is a test-only xorshift (not used for secrets).
// Run:     cargo test -p nexus-runtime --features docconv --test nti45_docconv
//          (NTI45_FUZZ_ITERS=N raises the fuzz iterations per fixture; default 25).
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
// =============================================================================
#![cfg(all(feature = "docconv", target_os = "linux", target_arch = "x86_64"))]

use nexus_runtime::doc_convert::{self, convert_isolated, HELPER_FLAG};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn helper() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nexus-docconv"))
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/docconv")
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(name)).unwrap_or_else(|_| panic!("fixture {name}"))
}

/// Lower-case alphanumeric words; Markdown punctuation and table pipes are ignored.
fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_lowercase())
        .collect()
}

/// Multiset word recall of `truth` inside `got` (every truth word must be matched by a distinct got word).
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

/// Rows of the first Markdown table that holds `marker`: cells per row, separator rows skipped.
fn table_shape(md: &str, marker: &str) -> Option<Vec<usize>> {
    let lines: Vec<&str> = md.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim_start().starts_with('|') && l.contains(marker))?;
    let mut start = at;
    while start > 0 && lines[start - 1].trim_start().starts_with('|') {
        start -= 1;
    }
    let mut rows = Vec::new();
    for l in &lines[start..] {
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

fn convert(name: &str) -> Result<doc_convert::Converted, String> {
    let label = doc_convert::label_for_name(name).expect("label");
    convert_isolated(&helper(), &read(name), label, Duration::from_secs(60))
}

#[test]
fn every_fixture_converts_with_high_recall_and_tables_keep_their_cells() {
    let source = String::from_utf8(read("source.md")).unwrap();
    let slides = String::from_utf8(read("slides.md")).unwrap();
    let table = String::from_utf8(read("table.csv")).unwrap();
    let cases: &[(&str, &str, Option<&str>)] = &[
        ("report.docx", &source, Some("Seeds")),
        ("report.odt", &source, Some("Seeds")),
        ("report.epub", &source, Some("Seeds")),
        ("report.rtf", &source, Some("Seeds")),
        ("report.doc", &source, Some("Seeds")),
        ("report.pdf", &source, None),
        ("slides.pptx", &slides, None),
        ("table.csv", &table, Some("Seeds")),
        ("table.xlsx", &table, Some("Seeds")),
        ("table.ods", &table, Some("Seeds")),
        ("table.xls", &table, Some("Seeds")),
    ];
    let mut report = Vec::new();
    let mut failures = Vec::new();
    for (name, truth, table_marker) in cases {
        let c = convert(name).unwrap_or_else(|e| panic!("{name}: {e}"));
        let r = recall(truth, &c.markdown);
        let shape = table_marker.and_then(|m| table_shape(&c.markdown, m));
        report.push(format!(
            "{name}: recall {:.4} ({} bytes md) table {:?}",
            r,
            c.markdown.len(),
            shape
        ));
        // Plan gate (NTI-1): text recall >= 98% against the known source text.
        if r < 0.98 {
            failures.push(format!("{name} recall {r:.4}"));
        }
        // Plan gate: every table keeps its cell count (4 rows x 3 cells).
        if table_marker.is_some() && shape.as_deref() != Some(&[3, 3, 3, 3][..]) {
            failures.push(format!("{name} table {shape:?}"));
        }
        assert_eq!(c.converter, doc_convert::CONVERTER_ID);
        assert_eq!(c.input_sha256.len(), 64);
    }
    println!("NTI45-RECALL\n{}", report.join("\n"));
    assert!(
        failures.is_empty(),
        "gate failures: {failures:?}\n{}",
        report.join("\n")
    );
}

#[test]
fn helper_imprisons_itself_even_when_spawned_without_the_parent_hardening() {
    // Spawned plainly (no pre_exec): the helper's own seccomp filter must still go on before parsing.
    let mut child = Command::new(helper())
        .args([HELPER_FLAG, "docx"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&read("report.docx"))
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let a: doc_convert::HelperAnswer = serde_json::from_slice(&out.stdout).unwrap();
    assert!(a.imprisoned, "a file open still worked inside the helper");
    assert!(a.markdown.unwrap().contains("Willow Lane"));
}

#[test]
fn helper_argv_is_fixed() {
    let run = |args: &[&str]| {
        Command::new(helper())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .code()
    };
    assert_eq!(run(&[HELPER_FLAG, "exe"]), Some(64));
    assert_eq!(run(&[HELPER_FLAG, "docx", "extra"]), Some(64));
    assert_eq!(run(&[HELPER_FLAG]), Some(64)); // the flag without a label is refused
    assert_eq!(run(&["--bogus"]), Some(64));
    assert_eq!(run(&[]), Some(64));
    assert_eq!(run(&["--version"]), Some(0));
}

#[test]
fn hostile_documents_are_refused_or_harmless_and_fast() {
    let mut lines = Vec::new();
    for name in [
        "bomb-honest.docx",
        "bomb-lying.docx",
        "deep-xml.docx",
        "entities.docx",
        "xxe.docx",
    ] {
        let t = Instant::now();
        let r = convert_isolated(
            &helper(),
            &read(&format!("hostile/{name}")),
            "docx",
            Duration::from_secs(60),
        );
        let secs = t.elapsed().as_secs_f64();
        lines.push(format!(
            "{name}: {:?} in {secs:.2}s",
            r.as_ref().map(|c| c.markdown.len())
        ));
        match &r {
            Err(code) => {
                // A refusal is fine; a crash, a hang or a broken answer is not.
                for bad in [
                    "docconv-helper-crashed",
                    "docconv-timeout",
                    "docconv-bad-answer",
                    "docconv-not-imprisoned",
                ] {
                    assert!(!code.starts_with(bad), "{name}: {code}");
                }
            }
            Ok(c) => {
                // Entity chains are never expanded into a huge output, external entities never fetched.
                assert!(
                    c.markdown.len() < 64 * 1024,
                    "{name}: {} bytes",
                    c.markdown.len()
                );
                if name == "xxe.docx" {
                    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
                    let host = host.trim();
                    assert!(
                        host.is_empty() || !c.markdown.contains(host),
                        "external entity was resolved"
                    );
                }
            }
        }
        assert!(secs < 30.0, "{name} took {secs:.1}s");
    }
    // The honest bomb must be refused by a resource limit, not converted.
    assert!(
        lines[0].contains("Err(\"docconv-resource-limit:"),
        "{}",
        lines.join("\n")
    );
    println!("NTI45-HOSTILE\n{}", lines.join("\n"));
}

/// Test-only xorshift64* (deterministic fuzz schedule; never used for anything secret).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut v = input.to_vec();
    match rng.below(5) {
        0 => {
            for _ in 0..1 + rng.below(16) {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
        }
        1 => v.truncate(rng.below(v.len())),
        2 => {
            let a = rng.below(v.len());
            let b = (a + rng.below(4096)).min(v.len());
            let slice = v[a..b].to_vec();
            let at = rng.below(v.len());
            v.splice(at..at, slice);
        }
        3 => {
            let a = rng.below(v.len());
            let b = (a + rng.below(256)).min(v.len());
            v[a..b].iter_mut().for_each(|x| *x = 0xff);
        }
        _ => {
            for _ in 0..1 + rng.below(64) {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
        }
    }
    if v.is_empty() {
        v.push(0);
    }
    v
}

#[test]
fn seeded_mutation_fuzz_never_crashes_hangs_or_escapes() {
    let iters: usize = std::env::var("NTI45_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25);
    let mut rng = Rng(0x4E54_4934_3500_0001);
    let mut outcomes: HashMap<String, usize> = HashMap::new();
    let mut bad = Vec::new();
    let names = [
        "report.docx",
        "report.odt",
        "report.epub",
        "report.rtf",
        "report.doc",
        "report.pdf",
        "slides.pptx",
        "table.xlsx",
        "table.ods",
        "table.xls",
        "table.csv",
    ];
    for name in names {
        let base = read(name);
        let label = doc_convert::label_for_name(name).unwrap();
        for i in 0..iters {
            let m = mutate(&mut rng, &base);
            let key = match convert_isolated(&helper(), &m, label, Duration::from_secs(30)) {
                Ok(_) => "ok".to_string(),
                Err(code) => code.split(':').next().unwrap_or("").to_string(),
            };
            if matches!(
                key.as_str(),
                "docconv-helper-crashed"
                    | "docconv-timeout"
                    | "docconv-bad-answer"
                    | "docconv-not-imprisoned"
                    | "docconv-helper-failed"
            ) {
                bad.push(format!("{name}#{i}: {key}"));
            }
            *outcomes.entry(key).or_default() += 1;
        }
    }
    let mut summary: Vec<_> = outcomes.into_iter().collect();
    summary.sort();
    println!(
        "NTI45-FUZZ iters/fixture={iters} fixtures={} outcomes={summary:?} bad={}",
        names.len(),
        bad.len()
    );
    assert!(
        bad.is_empty(),
        "contained but unexpected helper failures: {bad:?}"
    );
}

#[test]
fn person_cli_converts_and_never_overwrites() {
    let dir = std::env::temp_dir().join(format!("nti45-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out.md");
    let input = fixtures().join("report.docx");
    let st = Command::new(helper())
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    assert!(std::fs::read_to_string(&out)
        .unwrap()
        .contains("Willow Lane"));
    // Second run to the same file: refused, the first output is untouched.
    let before = std::fs::read(&out).unwrap();
    let st = Command::new(helper())
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(3));
    assert_eq!(std::fs::read(&out).unwrap(), before);
    // stdin needs --format; with it the conversion works.
    let mut child = Command::new(helper())
        .args(["-", "--format", "DOCX"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&read("report.docx"))
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8(o.stdout).unwrap().contains("Willow Lane"));
    let st = Command::new(helper())
        .arg("-")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(2));
    // An unknown extension is refused before reading.
    let st = Command::new(helper())
        .arg(fixtures().join("source.md"))
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn documents_route_converts_a_docx_in_the_helper() {
    // SAFETY (test-only): this test binary sets the variable once; no other test here reads it.
    std::env::set_var(doc_convert::BIN_ENV, helper());
    let dir = std::env::temp_dir().join(format!("nti45-route-{}", std::process::id()));
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    let app = nexus_runtime::build_router(std::sync::Arc::new(
        nexus_runtime::RuntimeAppState::new(&models, Some(512)),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = nexus_tls::http_client_builder().no_proxy().build().unwrap();
    let b64 = base64_encode(&read("report.docx"));
    let body: serde_json::Value = client
        .post(format!("{base}/v1/nexus/documents/ingest"))
        .json(&serde_json::json!({ "name": "report.docx", "document": b64 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["converted"]["converter"], doc_convert::CONVERTER_ID);
    assert!(body["outcome"]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n == "converted:anydoc-0.2.5-nexus-1"));
    let hits: serde_json::Value = client
        .get(format!(
            "{base}/v1/nexus/documents/search?q=rainwater%20tank&k=3"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let top = &hits["citations"][0];
    assert_eq!(top["name"], "report.docx", "{hits}");
    // A document whose name is not a helper format is refused by name.
    let body: serde_json::Value = client
        .post(format!("{base}/v1/nexus/documents/ingest"))
        .json(&serde_json::json!({ "name": "run.exe", "document": "AAAA" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["refused"], "docconv-unsupported-format");
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Standard base64 (test-only encoder for the route request).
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
