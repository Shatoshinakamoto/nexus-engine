// =============================================================================
// File: claude-rust/core/tests/nti116_real_filters.rs
// Purpose: NTI-116 gate (ignored by default, needs the network): the Discover publisher and capability filters
//          return matching rows from the real Hugging Face API: a publisher-only browse lists only that publisher's
//          repositories, and a vision / embedding search returns rows whose task matches.
// Inputs:  live https://huggingface.co/api/models answers (public, no key).
// Security: requests are built only by hub::search_url_with (fixed host, encoded parameters); answers pass through
//           hub::normalize_search (bounded, validated ids), exactly as in the app.
// Run:     cargo test -p claude-rust-core --test nti116_real_filters -- --ignored --nocapture
// =============================================================================

use claude_rust_core::hub::{check_author, check_capability, normalize_search, search_url_with, SearchOpts};

async fn rows(query: &str, o: &SearchOpts) -> Vec<serde_json::Value> {
    let url = search_url_with(query, o);
    let body = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("request")
        .text()
        .await
        .expect("body");
    let v: serde_json::Value = serde_json::from_str(&body).expect("json");
    let out = normalize_search(&v);
    println!(
        "{url}\n  -> {} rows, first {:?}",
        out.len(),
        out.first().map(|r| r["id"].clone())
    );
    out
}

#[tokio::test]
#[ignore = "needs the network (real Hugging Face API)"]
async fn nti116_publisher_and_capability_filters_on_the_real_hub() {
    // Publisher-only browse: every row belongs to the publisher.
    let o = SearchOpts {
        format: Some("gguf"),
        sort: "downloads",
        author: check_author("lmstudio-community").unwrap(),
        capability: None,
        limit: 20,
        ..Default::default()
    };
    let r = rows("", &o).await;
    assert!(r.len() >= 10, "publisher browse returned {}", r.len());
    assert!(r.iter().all(|m| m["author"] == "lmstudio-community"), "{r:?}");

    // Vision within the publisher.
    let o = SearchOpts {
        capability: check_capability("vision").unwrap(),
        ..o
    };
    let r = rows("", &o).await;
    assert!(!r.is_empty());
    assert!(r.iter().all(|m| m["task"] == "image-text-to-text"), "{r:?}");

    // Embedding search across all publishers.
    let o = SearchOpts {
        format: Some("gguf"),
        sort: "downloads",
        author: None,
        capability: check_capability("embedding").unwrap(),
        limit: 10,
        ..Default::default()
    };
    let r = rows("embed", &o).await;
    assert!(!r.is_empty());
    assert!(r.iter().all(|m| m["task"] == "feature-extraction"), "{r:?}");

    // Tagged tool use: rows come back (tags are uploader-chosen, so only presence is checked).
    let o = SearchOpts {
        capability: check_capability("tools").unwrap(),
        ..o
    };
    assert!(!rows("qwen", &o).await.is_empty());
}
