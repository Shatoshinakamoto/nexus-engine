//! File: claude-rust/core/tests/nti119_real_modelscope.rs
//! Purpose: NTI-118/119 gate against the real ModelScope hub (ignored by default; needs network):
//!   1. A keyword search with the GGUF format filter finds the Embedding-GGUF/nomic-embed-text-v1.5-GGUF repository
//!      and every row is tagged `source: "modelscope"`.
//!   2. The repository's file list keeps only files that carry a SHA-256, and the Q2_K GGUF is among them.
//!   3. That real file (49 MB) is downloaded through the production download manager as a ModelScope job
//!      (redirects to ModelScope's CDN are checked hop by hop) and ends Done with the file's SHA-256 equal to the
//!      one ModelScope lists; the file lands in the ModelScope models folder, not the Hugging Face one.
//!   4. The same job with a wrong SHA-256 ends failed and leaves no final file.
//! Run: `cargo test -p claude-rust-core --test nti119_real_modelscope -- --ignored --nocapture`
//! Security: uses the production ReqwestSource (https only, manual redirects limited to modelscope.cn hosts,
//!           CWE-918/CWE-601) and writes only below a fresh temp folder; nothing from the download is executed.
//! Dependencies: claude-rust-core (hub, hub_downloads, model_sources, source_modelscope), reqwest, tokio.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use claude_rust_core::hub::{RepoId, SearchOpts};
use claude_rust_core::hub_downloads::{Downloads, Job, JobFile, JobState, ReqwestSource};
use claude_rust_core::model_sources::SourceId;
use claude_rust_core::source_modelscope as ms;
use serde_json::Value;

const REPO: &str = "Embedding-GGUF/nomic-embed-text-v1.5-GGUF";
const FILE: &str = "nomic-embed-text-v1.5.Q2_K.gguf";

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("nti119-real-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn manager(root: &std::path::Path) -> Arc<Downloads> {
    Downloads::new(
        root.join("models").join("hf"),
        None,
        Arc::new(ReqwestSource::new().expect("http client")),
        Arc::new(|_: &std::path::Path| Some(u64::MAX / 4)),
        1 << 30,
    )
}

/// GETs a JSON answer from the fixed ModelScope host (test-side fetch; the app uses the bridge's capped fetcher).
async fn get_json(url: &str) -> Value {
    assert!(
        SourceId::ModelScope.allows_url(url),
        "test URL must stay on ModelScope: {url}"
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

async fn wait_end(m: &Arc<Downloads>, id: &str, limit: Duration) -> Job {
    let start = Instant::now();
    loop {
        let j = m.get(id).expect("job");
        if matches!(j.state, JobState::Done | JobState::Failed) {
            return j;
        }
        assert!(
            start.elapsed() < limit,
            "timed out at {} bytes, state {:?}",
            j.done_bytes,
            j.state
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs network access to modelscope.cn"]
async fn real_modelscope_search_files_and_verified_download() {
    // 1. Search.
    let opts = SearchOpts {
        format: Some("gguf"),
        sort: "downloads",
        limit: 20,
        ..Default::default()
    };
    let rows = ms::normalize_search(&get_json(&ms::search_url("nomic-embed-text-v1.5", &opts)).await);
    println!("search rows: {}", rows.len());
    assert!(!rows.is_empty(), "search must return rows");
    assert!(
        rows.iter().all(|r| r["source"] == "modelscope"),
        "every row is tagged modelscope"
    );
    assert!(rows.iter().any(|r| r["id"] == REPO), "the GGUF repository is found");

    // 2. Files.
    let repo = RepoId::parse(REPO).unwrap();
    let files = ms::parse_files(&get_json(&ms::files_url(&repo, ms::DEFAULT_REVISION)).await);
    println!("files with SHA-256: {}", files.len());
    assert!(files.iter().all(|f| f.sha256.as_deref().is_some_and(|s| s.len() == 64)));
    let f = files.iter().find(|f| f.path == FILE).expect("Q2_K file listed").clone();
    let sha = f.sha256.clone().unwrap();

    // 3. Verified download.
    let root = tmp("ok");
    let m = manager(&root);
    let job = JobFile {
        path: f.path.clone(),
        size: f.size,
        sha256: Some(sha.clone()),
        done_sha256: None,
        remote: None,
    };
    let id = m
        .add_from(
            SourceId::ModelScope,
            repo.clone(),
            ms::DEFAULT_REVISION.into(),
            "Q2_K".into(),
            vec![job.clone()],
        )
        .expect("job added");
    let j = wait_end(&m, &id, Duration::from_secs(600)).await;
    println!("state {:?} bytes {} error {:?}", j.state, j.done_bytes, j.error);
    assert_eq!(j.state, JobState::Done, "download must finish: {:?}", j.error);
    let dir = m.job_dir_for(SourceId::ModelScope, &repo);
    assert!(
        dir.starts_with(root.join("models").join("modelscope")),
        "ModelScope files get their own folder"
    );
    let bytes = std::fs::read(dir.join(FILE)).expect("final file");
    assert_eq!(bytes.len() as u64, f.size);
    use sha2::Digest;
    let got: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, sha, "file SHA-256 equals ModelScope's listed SHA-256");
    println!("sha256 {got} OK");

    // 4. Wrong digest is refused.
    let root2 = tmp("bad");
    let m2 = manager(&root2);
    let bad = JobFile {
        sha256: Some("0".repeat(64)),
        ..job
    };
    let id2 = m2
        .add_from(
            SourceId::ModelScope,
            repo.clone(),
            ms::DEFAULT_REVISION.into(),
            "bad".into(),
            vec![bad],
        )
        .expect("job added");
    let j2 = wait_end(&m2, &id2, Duration::from_secs(600)).await;
    println!("bad-digest state {:?} error {:?}", j2.state, j2.error);
    assert_eq!(j2.state, JobState::Failed);
    assert!(
        !m2.job_dir_for(SourceId::ModelScope, &repo).join(FILE).exists(),
        "no final file on mismatch"
    );

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}
