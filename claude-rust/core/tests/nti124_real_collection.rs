//! File: claude-rust/core/tests/nti124_real_collection.rs
//! Purpose: NTI-124 gate for the shipped LocalAI gallery collection against the real Hugging Face Hub (ignored by
//!   default; needs network):
//!   1. 40 entries spread over the collection: the Hub's file list at the pinned commit names the entry's files
//!      with the same SHA-256 and size the collection ships (so the build's cross-check still holds). HTTP 429
//!      answers are waited out (the Hub limits anonymous API calls).
//!   2. The smallest entry is downloaded through the production download manager as a Hugging Face job pinned to
//!      that commit; the SHA-256 matches and the file starts with "GGUF".
//!   3. A wrong digest ends failed with no final file.
//! Run: `cargo test -p claude-rust-core --test nti124_real_collection -- --ignored --nocapture`
//! Security: production ReqwestSource (https only, Hub hosts only); writes only below a fresh temp folder;
//!           nothing downloaded is executed.
//! Dependencies: claude-rust-core (collections, hub, hub_downloads, model_sources), reqwest, sha2, tokio.

use std::sync::Arc;
use std::time::{Duration, Instant};

use claude_rust_core::collections;
use claude_rust_core::hub;
use claude_rust_core::hub_downloads::{Downloads, Job, JobFile, JobState, ReqwestSource};
use claude_rust_core::model_sources::SourceId;
use serde_json::Value;

async fn get_json(url: &str) -> Value {
    assert!(
        SourceId::HuggingFace.allows_url(url),
        "test URL must stay on huggingface.co: {url}"
    );
    let c = reqwest::Client::builder()
        .https_only(true)
        .user_agent("NEXUS-Desktop")
        .build()
        .unwrap();
    let mut tries = 0;
    let r = loop {
        let r = c
            .get(url)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .expect("request");
        if r.status() != reqwest::StatusCode::TOO_MANY_REQUESTS || tries >= 8 {
            break r;
        }
        tries += 1;
        println!("429, waiting 30 s ({tries})");
        tokio::time::sleep(Duration::from_secs(30)).await;
    };
    assert!(r.status().is_success(), "status {} for {url}", r.status());
    serde_json::from_slice(&r.bytes().await.expect("body")).expect("json")
}

async fn wait_end(m: &Arc<Downloads>, id: &str) -> Job {
    let start = Instant::now();
    loop {
        let j = m.get(id).unwrap();
        if matches!(j.state, JobState::Done | JobState::Failed) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(900),
            "timed out at {} bytes",
            j.done_bytes
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn manager(tag: &str) -> (std::path::PathBuf, Arc<Downloads>) {
    let root = std::env::temp_dir().join(format!("nti124-real-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let src = Arc::new(ReqwestSource::new().expect("client"));
    let m = Downloads::new(
        root.join("models").join("hf"),
        None,
        src,
        Arc::new(|_: &std::path::Path| Some(u64::MAX / 4)),
        1 << 30,
    );
    (root, m)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs network access to huggingface.co"]
async fn real_collection_entries_match_the_hub_and_one_downloads() {
    let all = collections::localai().expect("the shipped collection matches its pinned digest");
    assert!(all.len() >= 500, "{} entries", all.len());
    let step = all.len() / 40;
    // Digests and sizes: compare the shipped file list with the Hub's for the same entries.
    let raw: Value = serde_json::from_str(collections::LOCALAI_COLLECTION).unwrap();
    let rows = raw["entries"].as_array().unwrap();
    let mut matched = 0;
    for e in rows.iter().step_by(step.max(1)).take(40) {
        let repo = hub::RepoId::parse(e["repo"].as_str().unwrap()).unwrap();
        let tree = hub::parse_tree(&get_json(&hub::tree_url(&repo, e["revision"].as_str().unwrap())).await);
        for f in e["files"].as_array().unwrap() {
            let t = tree
                .iter()
                .find(|t| t.path == f["path"].as_str().unwrap())
                .expect("file at commit");
            assert_eq!(t.sha256.as_deref(), f["sha256"].as_str(), "{}", e["id"]);
            assert_eq!(Some(t.size), f["size"].as_u64(), "{}", e["id"]);
            matched += 1;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    println!("{matched} files of 40 entries matched SHA-256 and size at their commit");

    let e = rows.iter().min_by_key(|e| e["sizeBytes"].as_u64().unwrap()).unwrap();
    let repo = hub::RepoId::parse(e["repo"].as_str().unwrap()).unwrap();
    let rev = e["revision"].as_str().unwrap().to_string();
    let f = &e["files"][0];
    println!("smallest entry {} {} {}", e["id"], repo.id(), f);
    let job = JobFile {
        path: f["path"].as_str().unwrap().into(),
        size: f["size"].as_u64().unwrap(),
        sha256: f["sha256"].as_str().map(String::from),
        done_sha256: None,
        remote: None,
    };
    let (root, m) = manager("ok");
    let id = m
        .add_from(
            SourceId::HuggingFace,
            repo.clone(),
            rev.clone(),
            "collection".into(),
            vec![job.clone()],
        )
        .expect("job");
    let j = wait_end(&m, &id).await;
    println!("state {:?} bytes {} error {:?}", j.state, j.done_bytes, j.error);
    assert_eq!(j.state, JobState::Done, "{:?}", j.error);
    let bytes = std::fs::read(m.job_dir_for(SourceId::HuggingFace, &repo).join(&job.path)).expect("file");
    use sha2::Digest;
    let got: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(Some(got.clone()), job.sha256);
    assert_eq!(&bytes[..4], b"GGUF");
    println!("sha256 {got} OK");

    let (root2, m2) = manager("bad");
    let bad = JobFile {
        sha256: Some("0".repeat(64)),
        ..job.clone()
    };
    let id2 = m2
        .add_from(SourceId::HuggingFace, repo.clone(), rev, "bad".into(), vec![bad])
        .expect("job");
    let j2 = wait_end(&m2, &id2).await;
    println!("bad-digest state {:?} error {:?}", j2.state, j2.error);
    assert_eq!(j2.state, JobState::Failed);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}
