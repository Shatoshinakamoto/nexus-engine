//! File: claude-rust/core/tests/nti122_real_civitai.rs
//! Purpose: NTI-122 gate against Civitai's real public API (ignored by default; needs network):
//!   1. A real search (`watercolor`, LoRA, nsfw=false) is screened by the safe-content lock: every kept row has
//!      nsfwLevel 1 and passes source_civitai::model_is_safe; the count of hidden rows is printed.
//!   2. Searches for mature-signalling words return no kept row that fails the lock.
//!   3. "Remarkable Austrian Watercolor" (model 83761, version 89026, a 4.7 MB SD 1.5 LoRA) becomes a safetensors
//!      option with Civitai's SHA-256; it is downloaded through the production download manager as a Civitai job
//!      (civitai.com redirects to its delivery bucket, checked hop by hop), its SHA-256 matches, and the file
//!      parses as safetensors (8-byte header length + JSON).
//!   4. A wrong digest ends failed with no final file.
//! Run: `cargo test -p claude-rust-core --test nti122_real_civitai -- --ignored --nocapture`
//! Security: production ReqwestSource (https only, manual redirects limited to civitai.com and its bucket); no
//!           API key is used; writes only below a fresh temp folder; nothing downloaded is executed.
//! Dependencies: claude-rust-core (hub_downloads, model_sources, source_civitai, hub), reqwest, sha2, tokio.

use std::sync::Arc;
use std::time::{Duration, Instant};

use claude_rust_core::hub::{RepoId, SearchOpts};
use claude_rust_core::hub_downloads::{Downloads, Job, JobFile, JobState, ReqwestSource};
use claude_rust_core::model_sources::SourceId;
use claude_rust_core::source_civitai as cv;
use serde_json::Value;

async fn get_json(url: &str) -> Value {
    assert!(
        SourceId::Civitai.allows_url(url),
        "test URL must stay on civitai.com: {url}"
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
    let root = std::env::temp_dir().join(format!("nti122-real-{tag}-{}", std::process::id()));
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
#[ignore = "needs network access to civitai.com"]
async fn real_civitai_safe_search_and_verified_lora_download() {
    let o = SearchOpts {
        format: Some("lora"),
        sort: "downloads",
        ..Default::default()
    };
    let (rows, hidden) = cv::normalize_search(&get_json(&cv::search_url("watercolor", &o, false)).await, false);
    println!("watercolor: {} kept, {hidden} hidden by the lock", rows.len());
    assert!(!rows.is_empty(), "a real search returns safe rows");
    for q in ["sexy", "nude", "lingerie", "watercolor girl"] {
        let a = get_json(&cv::search_url(q, &SearchOpts::default(), false)).await;
        let raw = a["items"].as_array().cloned().unwrap_or_default();
        let (kept, hid) = cv::normalize_search(&a, false);
        // Every kept row must be one whose raw answer passes the lock.
        for k in &kept {
            let id: u64 = k["id"]
                .as_str()
                .unwrap()
                .trim_start_matches("civitai/")
                .parse()
                .unwrap();
            let m = raw.iter().find(|m| m["id"].as_u64() == Some(id)).unwrap();
            assert!(
                cv::model_allowed(m, false) && m["nsfwLevel"] == 1,
                "{q}: {id} kept but not safe"
            );
        }
        println!("{q}: {} raw, {} kept, {hid} hidden", raw.len(), kept.len());
    }

    // D10 (2026-12-13): with mature content switched on, adult rows are kept, but never one marked `minor` or
    // `poi`, never one with a child-safety word. Levels 1..=63 are all allowed (Civitai sets bit 32 on most explicit models).
    for q in ["nude", "anime girl"] {
        let a = get_json(&cv::search_url(q, &SearchOpts::default(), true)).await;
        let raw = a["items"].as_array().cloned().unwrap_or_default();
        let (kept, hid) = cv::normalize_search(&a, true);
        let mut mature_rows = 0;
        for k in &kept {
            let id: u64 = k["id"]
                .as_str()
                .unwrap()
                .trim_start_matches("civitai/")
                .parse()
                .unwrap();
            let m = raw.iter().find(|m| m["id"].as_u64() == Some(id)).unwrap();
            assert!(m["minor"] == false && m["poi"] == false, "{q}: {id} minor/poi kept");
            let text = format!("{} {}", m["name"], m["tags"]).to_ascii_lowercase();
            let words: Vec<&str> = text.split(|c: char| !c.is_ascii_alphanumeric()).collect();
            assert!(
                !words.iter().any(|w| cv::CHILD_WORDS.contains(w)),
                "{q}: {id} child word kept"
            );
            if m["nsfwLevel"] != 1 {
                mature_rows += 1;
                assert!(
                    !words.iter().any(|w| cv::CHILD_WORDS_MATURE.contains(w)),
                    "{q}: {id} young word kept on a mature row"
                );
            }
        }
        println!(
            "mature on, {q}: {} raw, {} kept ({mature_rows} mature), {hid} hidden by the child-safety lock",
            raw.len(),
            kept.len()
        );
        assert!(mature_rows > 0, "{q}: the switch shows mature rows");
    }

    let repo = RepoId::parse("civitai/83761").unwrap();
    let m = get_json(&cv::info_url(&repo).unwrap()).await;
    assert!(
        cv::normalize_info(&repo, &m, false).is_ok(),
        "the gate model passes the lock"
    );
    let vars = cv::variants(&m, false);
    let v = vars.iter().find(|v| v["id"] == "89026").expect("version 89026");
    let f = &v["files"][0];
    println!("option: {f}");
    let job = JobFile {
        path: f["path"].as_str().unwrap().into(),
        size: f["size"].as_u64().unwrap(),
        sha256: f["sha256"].as_str().map(String::from),
        done_sha256: None,
        remote: f["remote"].as_str().map(String::from),
    };
    let (root, mgr) = manager("ok");
    let id = mgr
        .add_from(
            SourceId::Civitai,
            repo.clone(),
            "89026".into(),
            "v1".into(),
            vec![job.clone()],
        )
        .expect("job");
    let j = wait_end(&mgr, &id).await;
    println!("state {:?} bytes {} error {:?}", j.state, j.done_bytes, j.error);
    assert_eq!(j.state, JobState::Done, "{:?}", j.error);
    let bytes = std::fs::read(mgr.job_dir_for(SourceId::Civitai, &repo).join(&job.path)).expect("file");
    use sha2::Digest;
    let got: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(Some(got.clone()), job.sha256, "SHA-256 equals Civitai's");
    let n = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
    assert!(n > 2 && 8 + n <= bytes.len(), "safetensors header length");
    let _: Value = serde_json::from_slice(&bytes[8..8 + n]).expect("safetensors header is JSON");
    println!("sha256 {got} OK, safetensors header {n} bytes");

    let (root2, m2) = manager("bad");
    let bad = JobFile {
        sha256: Some("0".repeat(64)),
        ..job.clone()
    };
    let id2 = m2
        .add_from(SourceId::Civitai, repo.clone(), "89026".into(), "bad".into(), vec![bad])
        .expect("job");
    let j2 = wait_end(&m2, &id2).await;
    println!("bad-digest state {:?} error {:?}", j2.state, j2.error);
    assert_eq!(j2.state, JobState::Failed);
    assert!(!m2.job_dir_for(SourceId::Civitai, &repo).join(&job.path).exists());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}
