//! File: claude-rust/core/tests/nti125_real_openrouter.rs
//! Purpose: NTI-125 gate against OpenRouter's real public catalog (ignored by default; needs network):
//!   1. The catalog (`openrouter.ai/api/v1/models`, no key) normalises into at least 100 rows with prices and
//!      context lengths; every row id passes the allow-list.
//!   2. Open-weight rows link a Hugging Face repository; 5 of them are checked to exist on the Hub (so "download
//!      open weights" opens a real repository).
//!   3. The filters narrow the real list (vision, tools, open weights, free).
//!
//! Run: `cargo test -p claude-rust-core --test nti125_real_openrouter -- --ignored --nocapture`
//! Security: https only, two fixed hosts (openrouter.ai, huggingface.co); no key is sent; nothing is saved.
//! Dependencies: claude-rust-core (source_openrouter, hub), reqwest, tokio.

use std::time::Duration;

use claude_rust_core::hub::Capability;
use claude_rust_core::source_openrouter::{self as or, CloudFilter};
use serde_json::Value;

async fn get(url: &str) -> (u16, Vec<u8>) {
    assert!(url.starts_with("https://openrouter.ai/") || url.starts_with("https://huggingface.co/api/models/"));
    let c = reqwest::Client::builder()
        .https_only(true)
        .user_agent("NEXUS-Desktop")
        .build()
        .unwrap();
    let r = c
        .get(url)
        .timeout(Duration::from_secs(60))
        .send()
        .await
        .expect("request");
    (r.status().as_u16(), r.bytes().await.expect("body").to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs network access to openrouter.ai and huggingface.co"]
async fn real_openrouter_catalog_rows_filters_and_open_weight_links() {
    let (status, body) = get(or::MODELS_URL).await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_slice(&body).expect("json");
    let raw = v["data"].as_array().map(|a| a.len()).unwrap_or(0);
    let rows = or::normalize(&v);
    println!("catalog: {raw} models, {} rows kept", rows.len());
    assert!(rows.len() >= 100);
    assert!(rows.iter().all(|r| or::check_id(r["id"].as_str().unwrap()).is_some()));
    let priced = rows.iter().filter(|r| r["pricePromptPerM"].is_number()).count();
    let ctx = rows.iter().filter(|r| r["contextLength"].is_number()).count();
    println!("{priced} rows with a prompt price, {ctx} with a context length");
    assert!(priced * 10 >= rows.len() * 9 && ctx * 10 >= rows.len() * 9);

    let open: Vec<&Value> = rows.iter().filter(|r| r["hfRepo"].is_string()).collect();
    println!("{} open-weight rows with a Hugging Face repository", open.len());
    assert!(open.len() >= 20);
    for r in open.iter().step_by((open.len() / 5).max(1)).take(5) {
        let repo = r["hfRepo"].as_str().unwrap();
        let (s, _) = get(&format!("https://huggingface.co/api/models/{repo}")).await;
        println!("{} -> {repo}: HTTP {s}", r["id"]);
        // 401/403 = gated on the Hub (still a real repository; Discover says it is gated).
        assert!(matches!(s, 200 | 401 | 403), "{repo} answered {s}");
    }

    for (label, cap, f) in [
        ("vision", Some(Capability::Vision), CloudFilter::default()),
        ("tools", Some(Capability::ToolUse), CloudFilter::default()),
        (
            "open weights",
            None,
            CloudFilter {
                open_weight: true,
                free: false,
            },
        ),
        (
            "free",
            None,
            CloudFilter {
                open_weight: false,
                free: true,
            },
        ),
    ] {
        let all = rows.len().min(50);
        let n = or::search(rows.clone(), "", cap, f, "").len();
        println!("{label}: {n} rows shown (list capped at {all})");
        assert!(n > 0, "{label} keeps some rows");
    }
    assert!(!or::search(rows.clone(), "qwen", None, CloudFilter::default(), "").is_empty());
}
