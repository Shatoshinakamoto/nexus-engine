//! File: claude-rust/core/tests/nti121_real_dockerhub.rs
//! Purpose: NTI-121 gate against real Docker Hub (ignored by default; needs network):
//!   1. Searching the `ai/` namespace for "smollm2" finds ai/smollm2, tagged `source: "dockerhub"`.
//!   2. Its tag list gives a GGUF option `135m-q4_K_M`.
//!   3. The tag's registry manifest (anonymous pull token) is read into weight files addressed by digest.
//!   4. The GGUF layer (about 105 MB) is downloaded through the production download manager as a Docker Hub job
//!      (redirects to Docker's CDN checked hop by hop) and its SHA-256 equals the layer digest.
//! Run: `cargo test -p claude-rust-core --test nti121_real_dockerhub -- --ignored --nocapture`
//! Note: Docker Hub limits anonymous registry pulls per network (100 an hour); on a shared cloud address the
//!       manifest step can answer "pull limit reached". The test then fails with that message; record the run as
//!       blocked, not passed.
//! Security: production ReqwestSource (https only, manual redirects limited to Docker's hosts, token sent only to
//!           the registry); writes only below a fresh temp folder; nothing downloaded is executed.
//! Dependencies: claude-rust-core (hub, hub_downloads, model_sources, source_docker), reqwest, sha2, tokio.

use std::sync::Arc;
use std::time::{Duration, Instant};

use claude_rust_core::hub::{RepoId, SearchOpts};
use claude_rust_core::hub_downloads::{Downloads, JobFile, JobState, RangeSource, ReqwestSource};
use claude_rust_core::model_sources::SourceId;
use claude_rust_core::source_docker as dh;
use serde_json::Value;

const TAG: &str = "135m-q4_K_M";

async fn get_json(url: &str) -> Value {
    assert!(
        SourceId::DockerHub.allows_url(url),
        "test URL must stay on Docker Hub: {url}"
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs network access to Docker Hub"]
async fn real_dockerhub_search_tags_manifest_and_verified_download() {
    let rows = dh::normalize_search(
        &get_json(&dh::search_url(
            "smollm2",
            &SearchOpts {
                sort: "downloads",
                ..Default::default()
            },
        ))
        .await,
    );
    println!(
        "search rows: {:?}",
        rows.iter().map(|r| r["id"].clone()).collect::<Vec<_>>()
    );
    assert!(rows
        .iter()
        .all(|r| r["source"] == "dockerhub" && r["id"].as_str().unwrap().starts_with("ai/")));
    assert!(rows.iter().any(|r| r["id"] == "ai/smollm2"));

    let repo = RepoId::parse("ai/smollm2").unwrap();
    let variants = dh::variants(&get_json(&dh::tags_url(&repo)).await, None, 4096);
    println!(
        "tags: {:?}",
        variants.iter().map(|v| v["id"].clone()).collect::<Vec<_>>()
    );
    let v = variants.iter().find(|v| v["id"] == TAG).expect("GGUF tag listed");
    assert_eq!(v["kind"], "gguf");

    let src = Arc::new(ReqwestSource::new().expect("client"));
    let manifest = src
        .docker_manifest(repo.clone(), TAG.into())
        .await
        .expect("manifest (fails on the anonymous pull limit)");
    let files = dh::manifest_files(&manifest, &repo, TAG).expect("files");
    println!("manifest files: {files:?}");
    let gguf: Vec<_> = files.iter().filter(|f| f.path.ends_with(".gguf")).collect();
    assert_eq!(gguf.len(), 1);
    let f = gguf[0].clone();

    let root = std::env::temp_dir().join(format!("nti121-real-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let m = Downloads::new(
        root.join("models").join("hf"),
        None,
        src,
        Arc::new(|_: &std::path::Path| Some(u64::MAX / 4)),
        1 << 30,
    );
    let sha = f.digest.strip_prefix("sha256:").unwrap().to_string();
    let job = JobFile {
        path: f.path.clone(),
        size: f.size,
        sha256: Some(sha.clone()),
        done_sha256: None,
        remote: Some(f.digest.clone()),
    };
    let id = m
        .add_from(SourceId::DockerHub, repo.clone(), "main".into(), TAG.into(), vec![job])
        .expect("job added");
    let start = Instant::now();
    let j = loop {
        let j = m.get(&id).unwrap();
        if matches!(j.state, JobState::Done | JobState::Failed) {
            break j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(900),
            "timed out at {} bytes",
            j.done_bytes
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    println!("state {:?} bytes {} error {:?}", j.state, j.done_bytes, j.error);
    assert_eq!(j.state, JobState::Done, "{:?}", j.error);
    let path = m.job_dir_for(SourceId::DockerHub, &repo).join(&f.path);
    let bytes = std::fs::read(&path).expect("file");
    use sha2::Digest;
    let got: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, sha, "file SHA-256 equals the layer digest");
    assert_eq!(&bytes[..4], b"GGUF", "a real GGUF file");
    println!("sha256 {got} OK");
    let _ = std::fs::remove_dir_all(&root);
}
