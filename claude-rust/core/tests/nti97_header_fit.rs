//! File: claude-rust/core/tests/nti97_header_fit.rs
//! Purpose: NTI-97 gate (ignored by default; needs network): for every model on the NEXUS shelf, the desktop reads
//!          only the GGUF header(s) from the Hub and derives resident bytes and KV bytes per token; these must equal
//!          `nexus-fit`'s own header facts (runtime `fit_facts::model_facts`, NEXUS layout) recorded in
//!          `claude-rust/parity/gguf-header-facts.json`, so the Discover badge equals `nexus-fit` at any context.
//!          With `NTI97_DUMP_DIR=<dir>` it also writes each file's header prefix and true size there, which the
//!          runtime side (`crates/nexus-runtime/tests/nti97_header_facts.rs`) turns into that fixture.
//! Run: `cargo test -p claude-rust-core --test nti97_header_fit -- --ignored --nocapture`
//! Security: the production transport (Hub hosts only, CWE-918); only header bytes are read; dumped prefixes go to
//!           a folder the caller names and contain public model metadata only.
//! Dependencies: claude-rust-core (gguf_head, hub, hub_shelf, hub_downloads), tokio, serde_json.

use claude_rust_core::gguf_head;
use claude_rust_core::hub;
use claude_rust_core::hub_downloads::{RangeSource, ReqwestSource};
use claude_rust_core::hub_shelf;
use serde_json::Value;

/// Reads the first `n` bytes of `url` through the checked transport.
async fn prefix(src: &ReqwestSource, url: String, n: u64) -> Vec<u8> {
    let mut o = src.open(url, 0).await.ok().expect("open");
    let mut buf = Vec::new();
    while (buf.len() as u64) < n {
        match o.body.next().await.expect("chunk") {
            Some(c) => buf.extend_from_slice(&c),
            None => break,
        }
    }
    buf.truncate(n as usize);
    buf
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs network access to huggingface.co"]
async fn shelf_header_facts_equal_nexus_fit() {
    let src = ReqwestSource::new().expect("client");
    let fixture: Value = serde_json::from_str(include_str!("../../parity/gguf-header-facts.json")).expect("fixture");
    let dump = std::env::var_os("NTI97_DUMP_DIR").map(std::path::PathBuf::from);
    let mut checked = 0;
    let mut total_read = 0u64;
    for e in hub_shelf::shelf().expect("shelf") {
        for f in &e.files {
            let url = hub::resolve_url(&e.repo, &e.revision, &f.path);
            let (facts, n) = gguf_head::fetch_facts(&src, url.clone(), f.size)
                .await
                .expect("header facts");
            total_read += n;
            let name = f.path.rsplit('/').next().unwrap();
            println!(
                "{name}: arch {} resident {} kv/token {} header {n} bytes",
                facts.arch, facts.resident_bytes, facts.kv_bytes_per_token
            );
            if let Some(dir) = &dump {
                std::fs::create_dir_all(dir).unwrap();
                std::fs::write(dir.join(format!("{name}.prefix")), prefix(&src, url, n).await).unwrap();
                std::fs::write(dir.join(format!("{name}.size")), f.size.to_string()).unwrap();
                continue;
            }
            let want = &fixture["files"][name];
            assert!(want.is_object(), "{name} missing from the fixture");
            assert_eq!(
                facts.resident_bytes,
                want["resident_bytes"].as_u64().unwrap(),
                "{name} resident"
            );
            assert_eq!(
                facts.kv_bytes_per_token,
                want["kv_bytes_per_token"].as_u64().unwrap(),
                "{name} kv"
            );
            assert_eq!(facts.params, want["params"].as_u64().unwrap(), "{name} params");
            assert_eq!(facts.arch, want["arch"].as_str().unwrap(), "{name} arch");
            checked += 1;
        }
    }
    println!("checked {checked} files, {total_read} header bytes read in total");
    if dump.is_none() {
        assert_eq!(
            checked,
            fixture["files"].as_object().unwrap().len(),
            "every fixture file checked"
        );
    }
}
