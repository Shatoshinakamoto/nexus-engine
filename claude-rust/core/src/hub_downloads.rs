//! File: claude-rust/core/src/hub_downloads.rs
//!
//! Purpose: the download manager behind Models › Discover (plan NTI-32): downloads the files of one variant from the
//! Hugging Face Hub into the NEXUS models folder (`~/.cache/nexus/models/hf/<owner>/<repo>/`, one of the folders
//! Models › Scan already searches), one job at a time, with pause, resume, cancel and retry. An interrupted file
//! continues from where it stopped (HTTP range request), and each file is checked against the SHA-256 the Hub lists
//! for it before it is moved into place. Job states are saved, so downloads survive an app restart (they come back
//! paused). Behaviour follows LM Studio's public docs (pause / resume / cancel / retry); nothing reverse engineered.
//! Inputs: jobs built by crate::hub_bridge from a checked repository, revision and file list (paths validated by
//! crate::hub); bytes from the Hub and its CDN (untrusted).
//! Outputs: files in the models folder; a job list for the window (no full paths, CWE-200).
//! Security:
//!  - Redirects are followed only to https hosts on the Hub's own domains (`huggingface.co`, `*.huggingface.co`,
//!    `*.hf.co`), at most 5 hops, each hop checked (CWE-918, CWE-601). Certificate checks stay on (CWE-295).
//!  - Every file is written to a `.nexus-partial` folder first and moved into place only after its SHA-256 equals
//!    the Hub's LFS hash; a mismatch deletes the partial file and fails the job (CWE-494, NIST SI-7). Small git files
//!    (config/tokenizer JSON, at most 16 MiB) have no SHA-256 on the Hub: they are accepted on exact size over TLS
//!    and their SHA-256 is recorded (accepted risk, docs/SECURITY-LOG.md 2026-12-12).
//!  - Destination paths are built from validated segments only and checked to stay inside the job folder
//!    (CWE-22); nothing from the network names a file.
//!  - More bytes than the listed size stop the file (CWE-400); free space must cover the rest of the job plus a
//!    2 GiB floor before each file starts (CWE-400, crate::limits::MIN_FREE_BYTES_FOR_PULL); a chunk that does not
//!    arrive within 60 s fails the file (retry continues it).
//!  - At most 64 jobs and 256 files per job; the saved state is owner-only app data read with a size cap and parsed
//!    as bounded JSON (CWE-400, CWE-502).
//!
//! Dependencies: reqwest (already pinned) for the real transport, sha2, tokio; the transport is a trait so tests run
//! with an in-memory server that can drop connections, ignore ranges or send wrong bytes.

use std::collections::HashMap;
use std::future::Future;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::hub::{check_repo_path, check_revision, resolve_url, RepoId};

/// Most jobs kept in the list.
pub const MAX_JOBS: usize = 64;
/// Most files in one job.
pub const MAX_FILES: usize = 256;
/// Largest single file accepted (2 TiB).
pub const MAX_FILE_BYTES: u64 = 2 << 40;
/// Largest git (non-LFS) file accepted without a Hub SHA-256.
pub const MAX_PLAIN_FILE_BYTES: u64 = 16 << 20;
/// Time allowed for one chunk to arrive.
pub const CHUNK_TIMEOUT: Duration = Duration::from_secs(60);
/// Folder for partial files inside each job folder.
pub const PARTIAL_DIR: &str = ".nexus-partial";

/// A boxed future that may borrow (for the chunk reader).
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a transfer failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DlError {
    /// Connection, TLS, refused redirect or server error; the message is safe to show.
    Transfer(String),
    /// No chunk within [`CHUNK_TIMEOUT`].
    Timeout,
}

/// An open response body.
pub trait Chunks: Send {
    /// The next chunk, None at the end.
    fn next(&mut self) -> BoxFut<'_, Result<Option<Vec<u8>>, DlError>>;
}

/// The answer to a ranged GET.
pub struct Opened {
    /// 200 (whole file from byte 0) or 206 (from the asked offset).
    pub status: u16,
    /// For 206: the first byte the server sends (from Content-Range).
    pub range_start: Option<u64>,
    pub body: Box<dyn Chunks>,
}

/// The HTTP side: one GET of `url` from byte `start`.
pub trait RangeSource: Send + Sync {
    fn open(&self, url: String, start: u64) -> BoxFut<'static, Result<Opened, DlError>>;
}

/// True for a host the Hub serves files from.
pub fn allowed_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    // SECURITY: exact domain or a subdomain of the Hub's own domains only (CWE-918).
    h == "huggingface.co" || h.ends_with(".huggingface.co") || h == "hf.co" || h.ends_with(".hf.co")
}

/// The real transport: reqwest with a checked redirect policy.
pub struct ReqwestSource {
    client: reqwest::Client,
}

impl ReqwestSource {
    /// @throws reqwest::Error when the TLS backend cannot start.
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            // SECURITY: each redirect target must be https on a Hub domain; at most 5 hops (CWE-601, CWE-918).
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                let ok = attempt.previous().len() < 5
                    && attempt.url().scheme() == "https"
                    && attempt.url().host_str().is_some_and(allowed_host)
                    && attempt.url().username().is_empty();
                if ok {
                    attempt.follow()
                } else {
                    attempt.error("redirect to a host outside the Hugging Face Hub")
                }
            }))
            // SECURITY: https only; certificate checks on (CWE-319, CWE-295).
            .https_only(true)
            .user_agent("NEXUS-Desktop")
            .connect_timeout(Duration::from_secs(20))
            .build()?;
        Ok(ReqwestSource { client })
    }
}

struct ReqwestChunks(reqwest::Response);

impl Chunks for ReqwestChunks {
    fn next(&mut self) -> BoxFut<'_, Result<Option<Vec<u8>>, DlError>> {
        Box::pin(async move {
            match tokio::time::timeout(CHUNK_TIMEOUT, self.0.chunk()).await {
                Err(_) => Err(DlError::Timeout),
                Ok(Err(_)) => Err(DlError::Transfer("The connection dropped.".into())),
                Ok(Ok(c)) => Ok(c.map(|b| b.to_vec())),
            }
        })
    }
}

impl RangeSource for ReqwestSource {
    fn open(&self, url: String, start: u64) -> BoxFut<'static, Result<Opened, DlError>> {
        let client = self.client.clone();
        Box::pin(async move {
            let u = url::Url::parse(&url).map_err(|_| DlError::Transfer("Bad address.".into()))?;
            if u.scheme() != "https" || !u.host_str().is_some_and(allowed_host) {
                return Err(DlError::Transfer("Only Hugging Face addresses are downloaded.".into()));
            }
            let mut req = client.get(u);
            if start > 0 {
                req = req.header("range", format!("bytes={start}-"));
            }
            let resp = match tokio::time::timeout(Duration::from_secs(60), req.send()).await {
                Err(_) => return Err(DlError::Timeout),
                Ok(Err(e)) if e.is_redirect() => {
                    return Err(DlError::Transfer(
                        "The Hub redirected outside its own domains; nothing was saved.".into(),
                    ))
                }
                Ok(Err(_)) => return Err(DlError::Transfer("The Hub could not be reached.".into())),
                Ok(Ok(r)) => r,
            };
            let status = resp.status().as_u16();
            let range_start = resp
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_start);
            if status == 401 || status == 403 {
                return Err(DlError::Transfer(
                    "This repository needs a sign-in (gated or private).".into(),
                ));
            }
            if status != 200 && status != 206 {
                return Err(DlError::Transfer(format!("The Hub answered HTTP {status}.")));
            }
            Ok(Opened {
                status,
                range_start,
                body: Box::new(ReqwestChunks(resp)),
            })
        })
    }
}

/// `bytes 100-199/1000` → 100.
pub fn parse_content_range_start(v: &str) -> Option<u64> {
    v.strip_prefix("bytes ")?.split('-').next()?.trim().parse().ok()
}

/// One file of a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobFile {
    pub path: String,
    pub size: u64,
    pub sha256: Option<String>,
    /// SHA-256 of the saved file once done.
    pub done_sha256: Option<String>,
}

/// Where a job stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobState {
    Queued,
    Running,
    Paused,
    Failed,
    Done,
    Cancelled,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            JobState::Queued => "queued",
            JobState::Running => "running",
            JobState::Paused => "paused",
            JobState::Failed => "failed",
            JobState::Done => "done",
            JobState::Cancelled => "cancelled",
        }
    }
    fn parse(s: &str) -> Option<JobState> {
        Some(match s {
            "queued" => JobState::Queued,
            "running" => JobState::Running,
            "paused" => JobState::Paused,
            "failed" => JobState::Failed,
            "done" => JobState::Done,
            "cancelled" => JobState::Cancelled,
            _ => return None,
        })
    }
}

/// One download job (one variant of one repository).
#[derive(Clone, Debug)]
pub struct Job {
    pub id: String,
    pub repo: RepoId,
    pub revision: String,
    pub label: String,
    pub files: Vec<JobFile>,
    pub state: JobState,
    /// Bytes of all files already on disk (done files plus the current partial file).
    pub done_bytes: u64,
    pub error: Option<String>,
    /// True after a hash mismatch (the partial file was removed).
    pub mismatch: bool,
    /// Times the server ignored a range and the file restarted from 0, and times a file resumed from an offset.
    pub restarts: u32,
    pub resumes: u32,
}

impl Job {
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).fold(0u64, u64::saturating_add)
    }

    /// The value the window sees: no local paths (CWE-200).
    pub fn to_value(&self) -> Value {
        json!({
            "id": self.id,
            "repo": self.repo.id(),
            "revision": self.revision,
            "label": self.label,
            "state": self.state.as_str(),
            "doneBytes": self.done_bytes,
            "totalBytes": self.total_bytes(),
            "files": self.files.iter().map(|f| json!({"path": f.path, "size": f.size, "sha256": f.sha256, "verified": f.done_sha256.is_some()})).collect::<Vec<_>>(),
            "error": self.error,
            "mismatch": self.mismatch,
            "resumes": self.resumes,
            "restarts": self.restarts,
        })
    }

    fn to_saved(&self) -> Value {
        let mut v = self.to_value();
        v["files"] = json!(self
            .files
            .iter()
            .map(|f| json!({"path": f.path, "size": f.size, "sha256": f.sha256, "doneSha256": f.done_sha256}))
            .collect::<Vec<_>>());
        v
    }

    fn from_saved(v: &Value) -> Option<Job> {
        let repo = RepoId::parse(v.get("repo")?.as_str()?)?;
        let revision = check_revision(v.get("revision")?.as_str()?)?;
        let id = v
            .get("id")?
            .as_str()
            .filter(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))?;
        let files = v
            .get("files")?
            .as_array()?
            .iter()
            .map(|f| {
                Some(JobFile {
                    path: check_repo_path(f.get("path")?.as_str()?)?,
                    size: f.get("size")?.as_u64().filter(|s| *s <= MAX_FILE_BYTES)?,
                    sha256: f
                        .get("sha256")
                        .and_then(Value::as_str)
                        .filter(|h| is_sha256(h))
                        .map(str::to_string),
                    done_sha256: f
                        .get("doneSha256")
                        .and_then(Value::as_str)
                        .filter(|h| is_sha256(h))
                        .map(str::to_string),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        if files.is_empty() || files.len() > MAX_FILES {
            return None;
        }
        let mut state = JobState::parse(v.get("state")?.as_str()?)?;
        // A job that was running when the app stopped comes back paused.
        if matches!(state, JobState::Running | JobState::Queued) {
            state = JobState::Paused;
        }
        Some(Job {
            id: id.to_string(),
            repo,
            revision,
            label: v
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(64)
                .collect(),
            files,
            state,
            done_bytes: v.get("doneBytes").and_then(Value::as_u64).unwrap_or(0),
            error: v
                .get("error")
                .and_then(Value::as_str)
                .map(|s| s.chars().take(300).collect()),
            mismatch: v.get("mismatch").and_then(Value::as_bool).unwrap_or(false),
            restarts: v.get("restarts").and_then(Value::as_u64).unwrap_or(0) as u32,
            resumes: v.get("resumes").and_then(Value::as_u64).unwrap_or(0) as u32,
        })
    }
}

fn is_sha256(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Free space of a folder (tests pass a fake).
pub type FreeSpace = Arc<dyn Fn(&Path) -> Option<u64> + Send + Sync>;

const RUN: u8 = 0;
const PAUSE: u8 = 1;
const CANCEL: u8 = 2;

/// The manager: the job list, the one worker, the controls.
pub struct Downloads {
    /// `<root>/<owner>/<repo>/` holds each job's files.
    root: PathBuf,
    /// The saved job list (`<data dir>/hub/downloads.json`); None = not saved (tests).
    state_file: Option<PathBuf>,
    source: Arc<dyn RangeSource>,
    free: FreeSpace,
    min_free: u64,
    jobs: Mutex<Vec<Job>>,
    /// Control flag of the running job.
    control: Mutex<HashMap<String, Arc<AtomicU8>>>,
    /// Ensures one worker at a time.
    worker: tokio::sync::Mutex<()>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Downloads {
    /// @param root the models folder for Hub downloads; @param state_file where the job list is saved.
    pub fn new(
        root: PathBuf,
        state_file: Option<PathBuf>,
        source: Arc<dyn RangeSource>,
        free: FreeSpace,
        min_free: u64,
    ) -> Arc<Self> {
        let jobs = state_file.as_deref().map(load_jobs).unwrap_or_default();
        Arc::new(Downloads {
            root,
            state_file,
            source,
            free,
            min_free,
            jobs: Mutex::new(jobs),
            control: Mutex::new(HashMap::new()),
            worker: tokio::sync::Mutex::new(()),
        })
    }

    /// The folder files of `repo` go to (validated segments only, CWE-22).
    /// The checked Hub transport, shared with the header-only fit check (NTI-97).
    pub fn source(&self) -> Arc<dyn RangeSource> {
        Arc::clone(&self.source)
    }

    pub fn job_dir(&self, repo: &RepoId) -> PathBuf {
        self.root.join(&repo.owner).join(&repo.name)
    }

    /// Where one file of a job ends up; None if it would leave the job folder.
    fn final_path(&self, job: &Job, file: &JobFile) -> Option<PathBuf> {
        let base = self.job_dir(&job.repo);
        let rel = check_repo_path(&file.path)?;
        let mut p = base.clone();
        for seg in rel.split('/') {
            p.push(seg);
        }
        // SECURITY: defence in depth: the joined path must still start with the job folder (CWE-22).
        p.starts_with(&base).then_some(p)
    }

    fn partial_path(&self, job: &Job, file: &JobFile) -> PathBuf {
        let name = format!("{}.part", file.path.replace('/', "__"));
        self.job_dir(&job.repo).join(PARTIAL_DIR).join(name)
    }

    /// All jobs, newest last.
    pub fn list(&self) -> Vec<Value> {
        lock(&self.jobs).iter().map(Job::to_value).collect()
    }

    /// One job by id.
    pub fn get(&self, id: &str) -> Option<Job> {
        lock(&self.jobs).iter().find(|j| j.id == id).cloned()
    }

    /// The folder a finished job's files are in (for the window's "Show in My Models"; shown as text only).
    pub fn folder_of(&self, id: &str) -> Option<PathBuf> {
        self.get(id).map(|j| self.job_dir(&j.repo))
    }

    /// Adds a job; the caller has validated the repository and files and asked the person.
    /// @returns the job id, or a message for the person.
    pub fn add(
        self: &Arc<Self>,
        repo: RepoId,
        revision: String,
        label: String,
        files: Vec<JobFile>,
    ) -> Result<String, String> {
        if files.is_empty() || files.len() > MAX_FILES {
            return Err(format!("A download can hold 1 to {MAX_FILES} files."));
        }
        for f in &files {
            if check_repo_path(&f.path).is_none() || f.size > MAX_FILE_BYTES {
                return Err("A file in this variant has a name or size NEXUS does not accept.".into());
            }
            // SECURITY: weights must carry the Hub's SHA-256; only small companion files may come without (CWE-494).
            if f.sha256.is_none() && f.size > MAX_PLAIN_FILE_BYTES {
                return Err(format!(
                    "{} has no SHA-256 on the Hub, so NEXUS will not download it.",
                    f.path
                ));
            }
            if crate::hub::file_kind(&f.path) == crate::hub::FileKind::Pickle {
                return Err("Pickle files are never downloaded: they can run code when loaded.".into());
            }
        }
        let id = crate::rng::random_hex(8).map_err(|_| "The download could not start.".to_string())?;
        {
            let mut jobs = lock(&self.jobs);
            if jobs.iter().any(|j| {
                j.repo == repo
                    && j.label == label
                    && matches!(j.state, JobState::Queued | JobState::Running | JobState::Paused)
            }) {
                return Err("This variant is already in the download list.".into());
            }
            // Drop the oldest finished jobs to stay within the cap.
            while jobs.len() >= MAX_JOBS {
                match jobs
                    .iter()
                    .position(|j| matches!(j.state, JobState::Done | JobState::Cancelled | JobState::Failed))
                {
                    Some(i) => {
                        jobs.remove(i);
                    }
                    None => return Err(format!("At most {MAX_JOBS} downloads can be listed. Cancel one first.")),
                }
            }
            jobs.push(Job {
                id: id.clone(),
                repo,
                revision,
                label: label.chars().take(64).collect(),
                files,
                state: JobState::Queued,
                done_bytes: 0,
                error: None,
                mismatch: false,
                restarts: 0,
                resumes: 0,
            });
        }
        self.save();
        self.kick();
        Ok(id)
    }

    /// Pause, resume, cancel, retry or remove a job.
    /// @returns Err with a message when the action does not apply.
    pub fn control(self: &Arc<Self>, id: &str, action: &str) -> Result<(), String> {
        let flag = lock(&self.control).get(id).cloned();
        let mut remove_files: Option<Job> = None;
        {
            let mut jobs = lock(&self.jobs);
            let Some(j) = jobs.iter_mut().find(|j| j.id == id) else {
                return Err("Unknown download.".into());
            };
            match (action, j.state) {
                ("pause", JobState::Running) => {
                    if let Some(f) = &flag {
                        f.store(PAUSE, Ordering::SeqCst);
                    }
                }
                ("pause", JobState::Queued) => j.state = JobState::Paused,
                ("resume" | "retry", JobState::Paused | JobState::Failed) => {
                    j.state = JobState::Queued;
                    j.error = None;
                }
                ("cancel", JobState::Running) => {
                    if let Some(f) = &flag {
                        f.store(CANCEL, Ordering::SeqCst);
                    }
                }
                ("cancel", JobState::Queued | JobState::Paused | JobState::Failed) => {
                    j.state = JobState::Cancelled;
                    remove_files = Some(j.clone());
                }
                ("remove", JobState::Done | JobState::Cancelled | JobState::Failed) => {
                    let i = jobs.iter().position(|j| j.id == id).unwrap_or(0);
                    let gone = jobs.remove(i);
                    if gone.state != JobState::Done {
                        remove_files = Some(gone);
                    }
                }
                _ => return Err(format!("A {} download cannot be told to {action}.", j.state.as_str())),
            }
        }
        if let Some(j) = remove_files {
            self.delete_partials(&j);
        }
        self.save();
        self.kick();
        Ok(())
    }

    fn delete_partials(&self, job: &Job) {
        for f in &job.files {
            let _ = std::fs::remove_file(self.partial_path(job, f));
        }
    }

    fn save(&self) {
        let Some(path) = &self.state_file else { return };
        let list: Vec<Value> = lock(&self.jobs).iter().map(Job::to_saved).collect();
        if let Some(dir) = path.parent() {
            let _ = crate::fsutil::ensure_private_dir(dir);
        }
        let text = serde_json::to_vec(&json!({ "version": 1, "jobs": list })).unwrap_or_default();
        let _ = crate::fsutil::write_file_atomic(path, &text);
    }

    fn update<F: FnOnce(&mut Job)>(&self, id: &str, f: F) {
        if let Some(j) = lock(&self.jobs).iter_mut().find(|j| j.id == id) {
            f(j);
        }
    }

    /// Starts the worker when it is not running (needs a tokio runtime).
    pub fn kick(self: &Arc<Self>) {
        let me = Arc::clone(self);
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move { me.work().await });
        }
    }

    /// Runs queued jobs one by one until none is left.
    pub async fn work(self: Arc<Self>) {
        let Ok(_guard) = self.worker.try_lock() else { return };
        loop {
            let next = {
                let mut jobs = lock(&self.jobs);
                let j = jobs.iter_mut().find(|j| j.state == JobState::Queued);
                j.map(|j| {
                    j.state = JobState::Running;
                    j.clone()
                })
            };
            let Some(job) = next else { break };
            let flag = Arc::new(AtomicU8::new(RUN));
            lock(&self.control).insert(job.id.clone(), Arc::clone(&flag));
            self.save();
            let outcome = self.run_job(job.clone(), &flag).await;
            lock(&self.control).remove(&job.id);
            match outcome {
                Ok(()) => self.update(&job.id, |j| {
                    j.state = JobState::Done;
                    j.done_bytes = j.total_bytes();
                }),
                Err(Stop::Paused) => self.update(&job.id, |j| j.state = JobState::Paused),
                Err(Stop::Cancelled) => {
                    self.update(&job.id, |j| j.state = JobState::Cancelled);
                    self.delete_partials(&job);
                }
                Err(Stop::Failed(msg, mismatch)) => self.update(&job.id, |j| {
                    j.state = JobState::Failed;
                    j.error = Some(msg);
                    j.mismatch |= mismatch;
                }),
            }
            self.save();
        }
    }

    async fn run_job(&self, job: Job, flag: &AtomicU8) -> Result<(), Stop> {
        let mut before: u64 = 0;
        for (i, file) in job.files.iter().enumerate() {
            let Some(dest) = self.final_path(&job, file) else {
                return Err(Stop::Failed("A file name would leave the models folder.".into(), false));
            };
            if file.done_sha256.is_some() && dest.is_file() {
                before = before.saturating_add(file.size);
                continue;
            }
            let remaining: u64 = job.files[i..].iter().map(|f| f.size).fold(0, u64::saturating_add);
            let dir = dest
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.job_dir(&job.repo));
            std::fs::create_dir_all(&dir)
                .map_err(|_| Stop::Failed("The models folder could not be created.".into(), false))?;
            let part = self.partial_path(&job, file);
            if let Some(p) = part.parent() {
                std::fs::create_dir_all(p)
                    .map_err(|_| Stop::Failed("The models folder could not be created.".into(), false))?;
            }
            let have = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
            // SECURITY: enough room for the rest of the job plus the floor, checked before each file (CWE-400).
            if let Some(free) = (self.free)(&dir) {
                let need = remaining.saturating_sub(have).saturating_add(self.min_free);
                if free < need {
                    return Err(Stop::Failed(
                        format!(
                            "Not enough free space: {} needed (including a 2 GiB reserve), {} free.",
                            gib(need),
                            gib(free)
                        ),
                        false,
                    ));
                }
            }
            let sha = self.fetch_file(&job, file, &part, before, flag).await?;
            match &file.sha256 {
                Some(want) if *want != sha => {
                    let _ = std::fs::remove_file(&part);
                    return Err(Stop::Failed(
                        format!(
                            "{} did not match the Hub's SHA-256, so it was deleted. Retry downloads it again.",
                            file.path
                        ),
                        true,
                    ));
                }
                _ => {}
            }
            std::fs::rename(&part, &dest)
                .map_err(|_| Stop::Failed("The finished file could not be moved into place.".into(), false))?;
            before = before.saturating_add(file.size);
            let idx = i;
            self.update(&job.id, |j| {
                if let Some(f) = j.files.get_mut(idx) {
                    f.done_sha256 = Some(sha.clone());
                }
                j.done_bytes = before;
            });
            self.save();
        }
        let _ = std::fs::remove_dir(self.job_dir(&job.repo).join(PARTIAL_DIR));
        Ok(())
    }

    /// Downloads one file into `part`, continuing from its current length; returns the SHA-256 of the whole file.
    async fn fetch_file(
        &self,
        job: &Job,
        file: &JobFile,
        part: &Path,
        before: u64,
        flag: &AtomicU8,
    ) -> Result<String, Stop> {
        let io = |_| Stop::Failed("Writing the file failed.".into(), false);
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(false)
            .write(true)
            .truncate(false)
            .open(part)
            .map_err(io)?;
        let mut have = f.metadata().map_err(io)?.len();
        if have > file.size {
            f.set_len(0).map_err(io)?;
            have = 0;
        }
        // Hash what is already there (a resumed file), then continue.
        let mut hasher = Sha256::new();
        if have > 0 {
            f.seek(SeekFrom::Start(0)).map_err(io)?;
            let mut buf = vec![0u8; 1 << 20];
            let mut left = have;
            while left > 0 {
                let n = f.read(&mut buf[..(left.min(1 << 20) as usize)]).map_err(io)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                left -= n as u64;
            }
        }
        if have == file.size {
            return Ok(hex(&hasher.finalize()));
        }
        let url = resolve_url(&job.repo, &job.revision, &file.path);
        let opened = self
            .source
            .open(url, have)
            .await
            .map_err(|e| Stop::Failed(dl_message(&e), false))?;
        if have > 0 {
            if opened.status == 206 && opened.range_start == Some(have) {
                self.update(&job.id, |j| j.resumes += 1);
            } else {
                // The server sent the whole file (or another range): start over from byte 0.
                f.set_len(0).map_err(io)?;
                have = 0;
                hasher = Sha256::new();
                self.update(&job.id, |j| j.restarts += 1);
                if opened.status == 206 {
                    return Err(Stop::Failed(
                        "The Hub sent an unexpected part of the file. Retry starts it again.".into(),
                        false,
                    ));
                }
            }
        }
        f.seek(SeekFrom::Start(have)).map_err(io)?;
        let mut body = opened.body;
        let mut written = have;
        loop {
            match flag.load(Ordering::SeqCst) {
                PAUSE => {
                    f.flush().map_err(io)?;
                    return Err(Stop::Paused);
                }
                CANCEL => return Err(Stop::Cancelled),
                _ => {}
            }
            let chunk = match body.next().await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => {
                    f.flush().map_err(io)?;
                    return Err(Stop::Failed(
                        format!("{} Retry continues where it stopped.", dl_message(&e)),
                        false,
                    ));
                }
            };
            // SECURITY: never write more than the listed size (CWE-400).
            if written.saturating_add(chunk.len() as u64) > file.size {
                drop(f);
                let _ = std::fs::remove_file(part);
                return Err(Stop::Failed(
                    format!("{} was larger than the Hub said, so it was deleted.", file.path),
                    true,
                ));
            }
            f.write_all(&chunk).map_err(io)?;
            hasher.update(&chunk);
            written += chunk.len() as u64;
            let done = before.saturating_add(written);
            self.update(&job.id, |j| j.done_bytes = done);
        }
        f.flush().map_err(io)?;
        if written != file.size {
            return Err(Stop::Failed(
                format!("{} stopped early. Retry continues where it stopped.", file.path),
                false,
            ));
        }
        Ok(hex(&hasher.finalize()))
    }
}

enum Stop {
    Paused,
    Cancelled,
    Failed(String, bool),
}

fn dl_message(e: &DlError) -> String {
    match e {
        DlError::Timeout => "The Hub stopped sending data for 60 seconds.".into(),
        DlError::Transfer(m) => m.clone(),
    }
}

fn gib(b: u64) -> String {
    format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn load_jobs(path: &Path) -> Vec<Job> {
    // SECURITY: owner-only app data, capped at 4 MiB, parsed as plain JSON with every field re-checked (CWE-502).
    let Ok(Some(text)) = crate::fsutil::read_text_capped(path, 4 << 20) else {
        return vec![];
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return vec![];
    };
    v.get("jobs")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Job::from_saved).take(MAX_JOBS).collect())
        .unwrap_or_default()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// An in-memory Hub: serves files by name, honours ranges, and can misbehave.
    pub struct FakeHub {
        pub files: Mutex<HashMap<String, Vec<u8>>>,
        /// Cut the connection after this many bytes of the next open (once).
        pub cut_after: Mutex<Option<usize>>,
        /// Ignore Range headers (send 200 + whole file).
        pub ignore_range: std::sync::atomic::AtomicBool,
        /// Wait this long between chunks (for pause tests).
        pub slow: Mutex<Option<Duration>>,
        pub opens: Mutex<Vec<(String, u64)>>,
        pub chunk: AtomicUsize,
    }

    impl FakeHub {
        pub fn new(files: &[(&str, Vec<u8>)]) -> Arc<Self> {
            Arc::new(FakeHub {
                files: Mutex::new(files.iter().map(|(n, b)| (n.to_string(), b.clone())).collect()),
                cut_after: Mutex::new(None),
                ignore_range: Default::default(),
                slow: Mutex::new(None),
                opens: Mutex::new(vec![]),
                chunk: AtomicUsize::new(1000),
            })
        }
    }

    struct FakeBody {
        data: Vec<u8>,
        pos: usize,
        cut: Option<usize>,
        chunk: usize,
        slow: Option<Duration>,
    }

    impl Chunks for FakeBody {
        fn next(&mut self) -> BoxFut<'_, Result<Option<Vec<u8>>, DlError>> {
            Box::pin(async move {
                if let Some(d) = self.slow {
                    tokio::time::sleep(d).await;
                }
                if self.cut.is_some_and(|c| self.pos >= c) {
                    return Err(DlError::Transfer("The connection dropped.".into()));
                }
                if self.pos >= self.data.len() {
                    return Ok(None);
                }
                let mut end = (self.pos + self.chunk).min(self.data.len());
                if let Some(c) = self.cut {
                    end = end.min(c.max(self.pos + 1));
                }
                let c = self.data[self.pos..end].to_vec();
                self.pos = end;
                Ok(Some(c))
            })
        }
    }

    impl RangeSource for FakeHub {
        fn open(&self, url: String, start: u64) -> BoxFut<'static, Result<Opened, DlError>> {
            lock(&self.opens).push((url.clone(), start));
            let name = url.rsplit("/resolve/main/").next().unwrap_or("").to_string();
            let data = lock(&self.files).get(&name).cloned();
            let cut = lock(&self.cut_after).take();
            let ignore = self.ignore_range.load(Ordering::SeqCst);
            let chunk = self.chunk.load(Ordering::SeqCst);
            let slow = *lock(&self.slow);
            Box::pin(async move {
                let Some(data) = data else {
                    return Err(DlError::Transfer("The Hub answered HTTP 404.".into()));
                };
                let (status, from) = if start > 0 && !ignore {
                    (206, start as usize)
                } else {
                    (200, 0)
                };
                let body = data[from.min(data.len())..].to_vec();
                Ok(Opened {
                    status,
                    range_start: (status == 206).then_some(start),
                    body: Box::new(FakeBody {
                        data: body,
                        pos: 0,
                        cut,
                        chunk,
                        slow,
                    }),
                })
            })
        }
    }

    pub fn sha(b: &[u8]) -> String {
        hex(&Sha256::digest(b))
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-hubdl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn data(n: usize, seed: u8) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
    }

    fn mgr(root: &Path, hub: Arc<FakeHub>, free: u64) -> Arc<Downloads> {
        Downloads::new(
            root.join("models"),
            Some(root.join("state").join("downloads.json")),
            hub,
            Arc::new(move |_| Some(free)),
            1000,
        )
    }

    fn repo() -> RepoId {
        RepoId::parse("Org/Model-GGUF").unwrap()
    }

    /// Waits until no job is queued or running (the worker started by `add` may hold the turn).
    async fn settle(m: &Arc<Downloads>) {
        for _ in 0..2_000 {
            Arc::clone(m).work().await;
            if !lock(&m.jobs)
                .iter()
                .any(|j| matches!(j.state, JobState::Queued | JobState::Running))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("downloads did not settle");
    }

    #[tokio::test]
    async fn interrupted_download_resumes_and_verifies() {
        let root = tmp("resume");
        let a = data(10_000, 1);
        let hub = FakeHub::new(&[("m-Q4_K_M.gguf", a.clone())]);
        *lock(&hub.cut_after) = Some(4_000);
        let m = mgr(&root, Arc::clone(&hub), 1 << 40);
        let id = m
            .add(
                repo(),
                "main".into(),
                "Q4_K_M".into(),
                vec![JobFile {
                    path: "m-Q4_K_M.gguf".into(),
                    size: 10_000,
                    sha256: Some(sha(&a)),
                    done_sha256: None,
                }],
            )
            .unwrap();
        settle(&m).await;
        let j = m.get(&id).unwrap();
        assert_eq!(j.state, JobState::Failed, "{:?}", j.error);
        assert_eq!(j.done_bytes, 4_000);
        assert!(!j.mismatch);
        m.control(&id, "retry").unwrap();
        settle(&m).await;
        let j = m.get(&id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!(j.resumes, 1);
        assert_eq!(lock(&hub.opens)[1].1, 4_000, "the second request starts at byte 4,000");
        let saved = std::fs::read(root.join("models/Org/Model-GGUF/m-Q4_K_M.gguf")).unwrap();
        assert_eq!(saved, a);
        assert!(!root.join("models/Org/Model-GGUF").join(PARTIAL_DIR).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn hash_mismatch_is_refused_and_deleted() {
        let root = tmp("mismatch");
        let a = data(5_000, 2);
        let hub = FakeHub::new(&[("m.gguf", a.clone())]);
        let m = mgr(&root, hub, 1 << 40);
        let id = m
            .add(
                repo(),
                "main".into(),
                "GGUF".into(),
                vec![JobFile {
                    path: "m.gguf".into(),
                    size: 5_000,
                    sha256: Some("0".repeat(64)),
                    done_sha256: None,
                }],
            )
            .unwrap();
        settle(&m).await;
        let j = m.get(&id).unwrap();
        assert_eq!(j.state, JobState::Failed);
        assert!(j.mismatch);
        assert!(
            !root.join("models/Org/Model-GGUF/m.gguf").exists(),
            "never moved into place"
        );
        assert!(
            !root
                .join("models/Org/Model-GGUF")
                .join(PARTIAL_DIR)
                .join("m.gguf.part")
                .exists(),
            "partial deleted"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn server_ignoring_range_restarts_from_zero() {
        let root = tmp("norange");
        let a = data(8_000, 3);
        let hub = FakeHub::new(&[("m.gguf", a.clone())]);
        *lock(&hub.cut_after) = Some(3_000);
        let m = mgr(&root, Arc::clone(&hub), 1 << 40);
        let id = m
            .add(
                repo(),
                "main".into(),
                "GGUF".into(),
                vec![JobFile {
                    path: "m.gguf".into(),
                    size: 8_000,
                    sha256: Some(sha(&a)),
                    done_sha256: None,
                }],
            )
            .unwrap();
        settle(&m).await;
        hub.ignore_range.store(true, Ordering::SeqCst);
        m.control(&id, "retry").unwrap();
        settle(&m).await;
        let j = m.get(&id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!(j.restarts, 1);
        assert_eq!(std::fs::read(root.join("models/Org/Model-GGUF/m.gguf")).unwrap(), a);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn oversized_body_and_low_disk_are_refused() {
        let root = tmp("caps");
        let a = data(6_000, 4);
        let hub = FakeHub::new(&[("m.gguf", a.clone())]);
        let m = mgr(&root, Arc::clone(&hub), 1 << 40);
        // The Hub lists 5,000 bytes but sends 6,000.
        let id = m
            .add(
                repo(),
                "main".into(),
                "GGUF".into(),
                vec![JobFile {
                    path: "m.gguf".into(),
                    size: 5_000,
                    sha256: Some(sha(&a[..5000])),
                    done_sha256: None,
                }],
            )
            .unwrap();
        settle(&m).await;
        let j = m.get(&id).unwrap();
        assert_eq!(j.state, JobState::Failed);
        assert!(j.error.unwrap().contains("larger"));
        let small = mgr(&tmp("caps2"), hub, 5_500);
        let id = small
            .add(
                repo(),
                "main".into(),
                "GGUF".into(),
                vec![JobFile {
                    path: "m.gguf".into(),
                    size: 6_000,
                    sha256: Some(sha(&a)),
                    done_sha256: None,
                }],
            )
            .unwrap();
        settle(&small).await;
        let j = small.get(&id).unwrap();
        assert_eq!(j.state, JobState::Failed);
        assert!(j.error.unwrap().contains("Not enough free space"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pause_resume_cancel_and_restart_survival() {
        let root = tmp("pause");
        let a = data(50_000, 5);
        let hub = FakeHub::new(&[("m.gguf", a.clone())]);
        *lock(&hub.slow) = Some(Duration::from_millis(5));
        let m = mgr(&root, Arc::clone(&hub), 1 << 40);
        let id = m
            .add(
                repo(),
                "main".into(),
                "GGUF".into(),
                vec![JobFile {
                    path: "m.gguf".into(),
                    size: 50_000,
                    sha256: Some(sha(&a)),
                    done_sha256: None,
                }],
            )
            .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        m.control(&id, "pause").unwrap();
        settle(&m).await;
        let j = m.get(&id).unwrap();
        assert_eq!(j.state, JobState::Paused);
        assert!(j.done_bytes > 0 && j.done_bytes < 50_000);
        // The app restarts: the saved list comes back, the job is paused, and resume finishes it from the offset.
        drop(m);
        *lock(&hub.slow) = None;
        let m2 = mgr(&root, Arc::clone(&hub), 1 << 40);
        assert_eq!(m2.get(&id).unwrap().state, JobState::Paused);
        m2.control(&id, "resume").unwrap();
        settle(&m2).await;
        let j = m2.get(&id).unwrap();
        assert_eq!(j.state, JobState::Done, "{:?}", j.error);
        assert_eq!(j.resumes, 1);
        assert_eq!(std::fs::read(root.join("models/Org/Model-GGUF/m.gguf")).unwrap(), a);
        // Cancel removes the partial file.
        let b = data(50_000, 6);
        lock(&hub.files).insert("n.gguf".into(), b.clone());
        *lock(&hub.slow) = Some(Duration::from_millis(5));
        let id2 = m2
            .add(
                repo(),
                "main".into(),
                "N".into(),
                vec![JobFile {
                    path: "n.gguf".into(),
                    size: 50_000,
                    sha256: Some(sha(&b)),
                    done_sha256: None,
                }],
            )
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        m2.control(&id2, "cancel").unwrap();
        settle(&m2).await;
        assert_eq!(m2.get(&id2).unwrap().state, JobState::Cancelled);
        assert!(!root
            .join("models/Org/Model-GGUF")
            .join(PARTIAL_DIR)
            .join("n.gguf.part")
            .exists());
        assert!(m2.control(&id2, "pause").is_err());
        m2.control(&id2, "remove").unwrap();
        assert!(m2.get(&id2).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn bad_jobs_are_refused() {
        let root = tmp("bad");
        let m = mgr(&root, FakeHub::new(&[]), 1 << 40);
        let f = |p: &str, size: u64, sha: Option<String>| {
            vec![JobFile {
                path: p.into(),
                size,
                sha256: sha,
                done_sha256: None,
            }]
        };
        assert!(m
            .add(
                repo(),
                "main".into(),
                "x".into(),
                f("../x.gguf", 1, Some("a".repeat(64)))
            )
            .is_err());
        assert!(
            m.add(repo(), "main".into(), "x".into(), f("big.gguf", 1 << 30, None))
                .is_err(),
            "weights need a SHA-256"
        );
        assert!(m
            .add(
                repo(),
                "main".into(),
                "x".into(),
                f("pytorch_model.bin", 10, Some("a".repeat(64)))
            )
            .is_err());
        assert!(m.add(repo(), "main".into(), "x".into(), vec![]).is_err());
        assert!(m.list().is_empty());
        assert!(allowed_host("us.aws.cdn.hf.co"));
        assert!(allowed_host("cdn-lfs.huggingface.co"));
        assert!(!allowed_host("huggingface.co.evil.example"));
        assert!(!allowed_host("evilhf.co"));
        assert_eq!(parse_content_range_start("bytes 100-199/1000"), Some(100));
        let _ = std::fs::remove_dir_all(&root);
    }
}
