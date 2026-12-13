//! File: claude-rust/core/tests/nti32_real_hub.rs
//! Purpose: NTI-32 gate against the real Hugging Face Hub (ignored by default; needs network):
//!   1. An interrupted download resumes: a real GGUF download is stopped part-way, the download manager is dropped
//!      and created again from its saved state (as after an app restart), the job comes back paused, and resuming
//!      continues from the partial file with an HTTP Range request (resumes >= 1, no restart from zero) and ends with
//!      the file's SHA-256 equal to the Hub's LFS oid.
//!   2. A hash mismatch is refused: the same kind of file with a wrong expected SHA-256 ends failed, marked
//!      `mismatch`, and neither the partial nor a final file is left on disk.
//! Run: `cargo test -p claude-rust-core --test nti32_real_hub -- --ignored --nocapture`
//! Inputs: the pinned NEXUS shelf entry nomic-ai/nomic-embed-text-v1.5-GGUF (Apache-2.0) at commit 0188c9bf.
//! Security: uses the production ReqwestSource (https only, redirects only to huggingface.co / hf.co hosts,
//!           CWE-918) and writes only below a fresh temp folder; nothing is executed from the download.
//! Dependencies: claude-rust-core (hub, hub_downloads), tokio.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use claude_rust_core::hub::RepoId;
use claude_rust_core::hub_downloads::{Downloads, JobFile, JobState, ReqwestSource, PARTIAL_DIR};

const REPO: &str = "nomic-ai/nomic-embed-text-v1.5-GGUF";
const REV: &str = "0188c9bf409793f810680a5a431e7b899c46104c";
const Q4: (&str, u64, &str) = (
    "nomic-embed-text-v1.5.Q4_K_M.gguf",
    84_106_624,
    "d4e388894e09cf3816e8b0896d81d265b55e7a9fff9ab03fe8bf4ef5e11295ac",
);
const Q2: (&str, u64) = ("nomic-embed-text-v1.5.Q2_K.gguf", 49_361_088);

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("nti32-real-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn manager(root: &std::path::Path) -> Arc<Downloads> {
    Downloads::new(
        root.join("models"),
        Some(root.join("downloads.json")),
        Arc::new(ReqwestSource::new().expect("http client")),
        Arc::new(|_: &std::path::Path| Some(u64::MAX / 4)),
        1 << 30,
    )
}

async fn wait_for(
    m: &Arc<Downloads>,
    id: &str,
    limit: Duration,
    done: impl Fn(&claude_rust_core::hub_downloads::Job) -> bool,
) {
    let start = Instant::now();
    loop {
        let j = m.get(id).expect("job");
        if done(&j) {
            return;
        }
        assert!(
            start.elapsed() < limit,
            "timed out; job state {:?}, {} bytes, error {:?}",
            j.state,
            j.done_bytes,
            j.error
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn file(path: &str, size: u64, sha: &str) -> Vec<JobFile> {
    vec![JobFile {
        path: path.into(),
        size,
        sha256: Some(sha.into()),
        done_sha256: None,
        remote: None,
    }]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs network access to huggingface.co"]
async fn real_hub_interrupted_download_resumes_and_verifies() {
    let root = tmp("resume");
    let repo = RepoId::parse(REPO).unwrap();
    let m = manager(&root);
    let id = m
        .add(repo.clone(), REV.into(), "Q4_K_M".into(), file(Q4.0, Q4.1, Q4.2))
        .expect("job added");
    // Interrupt part-way: after at least 8 MB but before the end.
    wait_for(&m, &id, Duration::from_secs(300), |j| {
        j.done_bytes >= 8_000_000 || j.state == JobState::Done
    })
    .await;
    m.control(&id, "pause").expect("pause");
    wait_for(&m, &id, Duration::from_secs(30), |j| j.state == JobState::Paused).await;
    let at_pause = m.get(&id).unwrap().done_bytes;
    println!("interrupted at {at_pause} of {} bytes", Q4.1);
    assert!(
        at_pause > 0 && at_pause < Q4.1,
        "the download must be stopped part-way (got {at_pause})"
    );
    let partial = m.job_dir(&repo).join(PARTIAL_DIR).join(format!("{}.part", Q4.0));
    let partial_len = std::fs::metadata(&partial).expect("partial file kept").len();
    assert!(partial_len > 0);
    // "App restart": a new manager from the saved state file.
    drop(m);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let m = manager(&root);
    let j = m.get(&id).expect("job restored from saved state");
    assert_eq!(j.state, JobState::Paused, "a restored job waits for the person");
    m.control(&id, "resume").expect("resume");
    wait_for(&m, &id, Duration::from_secs(600), |j| {
        matches!(j.state, JobState::Done | JobState::Failed)
    })
    .await;
    let j = m.get(&id).unwrap();
    println!(
        "state {:?} resumes {} restarts {} error {:?}",
        j.state, j.resumes, j.restarts, j.error
    );
    assert_eq!(j.state, JobState::Done, "error: {:?}", j.error);
    assert!(j.resumes >= 1, "continued from the partial file with a Range request");
    assert_eq!(j.restarts, 0, "the Hub honoured the range; nothing restarted from zero");
    assert_eq!(j.files[0].done_sha256.as_deref(), Some(Q4.2));
    let final_path = m.job_dir(&repo).join(Q4.0);
    assert_eq!(std::fs::metadata(&final_path).unwrap().len(), Q4.1);
    assert!(!partial.exists(), "partial file removed after the move");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs network access to huggingface.co"]
async fn real_hub_hash_mismatch_is_refused() {
    let root = tmp("mismatch");
    let repo = RepoId::parse(REPO).unwrap();
    let m = manager(&root);
    let wrong = "0".repeat(64);
    let id = m
        .add(repo.clone(), REV.into(), "Q2_K".into(), file(Q2.0, Q2.1, &wrong))
        .expect("job added");
    wait_for(&m, &id, Duration::from_secs(600), |j| {
        matches!(j.state, JobState::Done | JobState::Failed)
    })
    .await;
    let j = m.get(&id).unwrap();
    println!("state {:?} mismatch {} error {:?}", j.state, j.mismatch, j.error);
    assert_eq!(j.state, JobState::Failed);
    assert!(j.mismatch, "marked as a hash mismatch");
    assert!(!m.job_dir(&repo).join(Q2.0).exists(), "no final file kept");
    assert!(
        !m.job_dir(&repo)
            .join(PARTIAL_DIR)
            .join(format!("{}.part", Q2.0))
            .exists(),
        "partial file deleted"
    );
    let _ = std::fs::remove_dir_all(&root);
}
