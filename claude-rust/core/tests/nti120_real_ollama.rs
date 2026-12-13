//! File: claude-rust/core/tests/nti120_real_ollama.rs
//! Purpose: NTI-120 gate against Ollama's real registry (ignored by default; needs network):
//!   1. `all-minilm:22m` (an Apache-2.0 embedding model, about 46 MB) is read by name into one download option
//!      whose GGUF file carries the model layer's digest; `smollm2:135m-instruct-q4_K_M` parses the same way.
//!   2. The GGUF is downloaded through the production download manager as an Ollama job (the registry redirects
//!      to its storage bucket, checked hop by hop), its SHA-256 equals the layer digest, and it starts with "GGUF".
//!   3. A wrong digest ends failed with no final file.
//!   ollama.com is never contacted (no search; its terms bar automated access).
//! Run: `cargo test -p claude-rust-core --test nti120_real_ollama -- --ignored --nocapture`
//! Security: production ReqwestSource (https only, manual redirects limited to the registry and its bucket);
//!           writes only below a fresh temp folder; nothing downloaded is executed.
//! Dependencies: claude-rust-core (hub_downloads, model_sources, source_ollama), reqwest, sha2, tokio.

use std::sync::Arc;
use std::time::{Duration, Instant};

use claude_rust_core::hub_downloads::{Downloads, Job, JobFile, JobState, ReqwestSource};
use claude_rust_core::model_sources::SourceId;
use claude_rust_core::source_ollama as ol;
use serde_json::Value;

async fn get_json(url: &str) -> Value {
    assert!(
        SourceId::Ollama.allows_url(url),
        "test URL must stay on the registry: {url}"
    );
    let c = reqwest::Client::builder()
        .https_only(true)
        .user_agent("NEXUS-Desktop")
        .build()
        .unwrap();
    let r = c
        .get(url)
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .expect("request");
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
    let root = std::env::temp_dir().join(format!("nti120-real-{tag}-{}", std::process::id()));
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
#[ignore = "needs network access to registry.ollama.ai"]
async fn real_ollama_pull_by_name_with_digest_check() {
    let (repo, tag) = ol::parse_name("smollm2:135m-instruct-q4_K_M").unwrap();
    let v =
        ol::variant(&get_json(&ol::manifest_url(&repo, &tag)).await, &repo, &tag, None, 4096).expect("smollm2 variant");
    println!("smollm2 option: {} bytes, {}", v["sizeBytes"], v["files"][0]["path"]);

    let (repo, tag) = ol::parse_name("all-minilm:22m").unwrap();
    assert_eq!(repo.id(), "library/all-minilm");
    let v = ol::variant(&get_json(&ol::manifest_url(&repo, &tag)).await, &repo, &tag, None, 4096).expect("variant");
    let f = &v["files"][0];
    println!("all-minilm option: {f}");
    let job = JobFile {
        path: f["path"].as_str().unwrap().into(),
        size: f["size"].as_u64().unwrap(),
        sha256: f["sha256"].as_str().map(String::from),
        done_sha256: None,
        remote: f["remote"].as_str().map(String::from),
    };
    let (root, m) = manager("ok");
    let id = m
        .add_from(
            SourceId::Ollama,
            repo.clone(),
            tag.clone(),
            tag.clone(),
            vec![job.clone()],
        )
        .expect("job");
    let j = wait_end(&m, &id).await;
    println!("state {:?} bytes {} error {:?}", j.state, j.done_bytes, j.error);
    assert_eq!(j.state, JobState::Done, "{:?}", j.error);
    let bytes = std::fs::read(m.job_dir_for(SourceId::Ollama, &repo).join(&job.path)).expect("file");
    use sha2::Digest;
    let got: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(Some(got.clone()), job.sha256, "SHA-256 equals the layer digest");
    assert_eq!(&bytes[..4], b"GGUF");
    println!("sha256 {got} OK");

    let (root2, m2) = manager("bad");
    let bad = JobFile {
        sha256: Some("0".repeat(64)),
        ..job.clone()
    };
    let id2 = m2
        .add_from(SourceId::Ollama, repo.clone(), tag.clone(), "bad".into(), vec![bad])
        .expect("job");
    let j2 = wait_end(&m2, &id2).await;
    println!("bad-digest state {:?} error {:?}", j2.state, j2.error);
    assert_eq!(j2.state, JobState::Failed);
    assert!(!m2.job_dir_for(SourceId::Ollama, &repo).join(&job.path).exists());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}
