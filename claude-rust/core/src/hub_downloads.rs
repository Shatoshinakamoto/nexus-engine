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
//! NTI-118 (2026-12-13): jobs carry a source (crate::model_sources): Hugging Face, ModelScope, Docker Hub, Ollama
//! or Civitai. File addresses come from `model_sources::file_url`; redirects are followed by hand, one hop at a
//! time (at most 5), each checked against the job's source hosts; a registry bearer token (Docker Hub, anonymous)
//! is sent only to the registry host, never to a redirect target (CWE-522). Sources other than Hugging Face give a
//! SHA-256 for every file, so none of their files is accepted without one.
//!
//! UIX-25 (2026-12-26): a job may name its own folder (a Studio model goes where the runtime looks for it). That folder
//! comes from the app's settings and crate::hub_studio, never from the window or the network, and is re-checked when
//! the saved list is read (CWE-22).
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

use crate::hub::{check_repo_path, check_revision, RepoId};
use crate::model_sources::{check_remote, file_url, SourceId, ALL_SOURCES};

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

    /// NTI-121: the model manifest of `ai/<name>:<tag>` from Docker Hub's registry (anonymous pull token).
    /// Transports without registry access answer with an error.
    fn docker_manifest(&self, _repo: RepoId, _tag: String) -> BoxFut<'static, Result<Value, String>> {
        Box::pin(async { Err("This transport cannot read registry manifests.".to_string()) })
    }
}

/// Largest manifest read (a model manifest is a few KiB).
const MANIFEST_MAX_BYTES: usize = 1 << 20;

/// Accepted manifest media types: CNCF ModelPack (current Docker models) and OCI / Docker image manifests (older).
const MANIFEST_ACCEPT: &str = "application/vnd.cncf.model.manifest.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

/// True for a host the Hub serves files from.
pub fn allowed_host(host: &str) -> bool {
    // SECURITY: exact domain or a subdomain of the Hub's own domains only (CWE-918).
    SourceId::HuggingFace.allows_host(host)
}

/// The source whose hosts serve `url` (hosts of different sources never overlap), or None.
pub fn source_of_url(url: &str) -> Option<SourceId> {
    ALL_SOURCES.into_iter().find(|s| s.allows_url(url))
}

/// Most redirect hops followed for one file.
const MAX_HOPS: usize = 5;

/// The real transport: reqwest with redirects followed by hand (each hop checked against the source's hosts).
pub struct ReqwestSource {
    client: reqwest::Client,
    /// Docker Hub anonymous pull tokens by repository scope, with the time they were fetched.
    tokens: Arc<Mutex<HashMap<String, (std::time::Instant, String)>>>,
}

impl ReqwestSource {
    /// @throws reqwest::Error when the TLS backend cannot start.
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            // SECURITY: no automatic redirects: `open` follows each hop itself after checking it (CWE-601, CWE-918).
            .redirect(reqwest::redirect::Policy::none())
            // SECURITY: https only; certificate checks on (CWE-319, CWE-295).
            .https_only(true)
            .user_agent("NEXUS-Desktop")
            .connect_timeout(Duration::from_secs(20))
            .build()?;
        Ok(ReqwestSource { client, tokens: Arc::new(Mutex::new(HashMap::new())) })
    }
}

/// An anonymous Docker Hub pull token for `repo` (`ai/<name>`), cached for 4 minutes (tokens last 5).
///
/// Security: the token request goes only to `auth.docker.io` with a fixed service and a scope built from the
/// checked repository path; the token is kept in memory and sent only to `registry-1.docker.io` (CWE-522).
async fn docker_token(
    client: &reqwest::Client,
    cache: &Mutex<HashMap<String, (std::time::Instant, String)>>,
    repo: &str,
) -> Result<String, DlError> {
    if let Some((at, t)) = lock(cache).get(repo) {
        if at.elapsed() < Duration::from_secs(240) {
            return Ok(t.clone());
        }
    }
    let mut u = url::Url::parse("https://auth.docker.io/token").expect("static url");
    u.query_pairs_mut().append_pair("service", "registry.docker.io").append_pair("scope", &format!("repository:{repo}:pull"));
    let fail = || DlError::Transfer("Docker Hub did not give a download token.".into());
    let resp = tokio::time::timeout(Duration::from_secs(30), client.get(u).send()).await.map_err(|_| DlError::Timeout)?.map_err(|_| fail())?;
    if !resp.status().is_success() {
        return Err(fail());
    }
    // SECURITY: bounded body (a token answer is a few KiB) (CWE-400).
    let body = resp.bytes().await.map_err(|_| fail())?;
    if body.len() > 64 * 1024 {
        return Err(fail());
    }
    let v: Value = serde_json::from_slice(&body).map_err(|_| fail())?;
    let t = v.get("token").and_then(Value::as_str).filter(|t| !t.is_empty() && t.len() < 16 * 1024).ok_or_else(fail)?;
    lock(cache).insert(repo.to_string(), (std::time::Instant::now(), t.to_string()));
    Ok(t.to_string())
}

/// `ai/smollm2` from `https://registry-1.docker.io/v2/ai/smollm2/blobs/...`.
fn docker_repo_of(u: &url::Url) -> Option<String> {
    let mut segs = u.path_segments()?;
    (segs.next()? == "v2").then_some(())?;
    let ns = segs.next()?;
    let name = segs.next()?;
    RepoId::parse(&format!("{ns}/{name}")).map(|r| r.id())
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
    /// Security: only `registry-1.docker.io/v2/ai/<checked name>/manifests/<checked tag>`; the pull token goes only
    /// there; no redirects are followed for manifests; the answer is capped at 1 MiB and must be JSON (CWE-918,
    /// CWE-522, CWE-400).
    fn docker_manifest(&self, repo: RepoId, tag: String) -> BoxFut<'static, Result<Value, String>> {
        let client = self.client.clone();
        let tokens = Arc::clone(&self.tokens);
        Box::pin(async move {
            if !crate::source_docker::in_namespace(&repo) || crate::source_docker::check_tag(&tag).is_none() {
                return Err("Unknown Docker Hub model or tag.".into());
            }
            let token = docker_token(&client, &tokens, &repo.id()).await.map_err(|e| match e {
                DlError::Transfer(m) => m,
                DlError::Timeout => "Docker Hub did not answer in time.".to_string(),
            })?;
            let url = format!("https://registry-1.docker.io/v2/{}/{}/manifests/{tag}", repo.owner, repo.name);
            let send = client.get(&url).bearer_auth(token).header(reqwest::header::ACCEPT, MANIFEST_ACCEPT).send();
            let resp = tokio::time::timeout(Duration::from_secs(30), send)
                .await
                .map_err(|_| "Docker Hub did not answer in time.".to_string())?
                .map_err(|_| "Docker Hub could not be reached.".to_string())?;
            match resp.status().as_u16() {
                200 => {}
                404 => return Err("Docker Hub has no such tag.".into()),
                429 => {
                    return Err("Docker Hub's anonymous pull limit for this network was reached. Try again later.".into())
                }
                s => return Err(format!("Docker Hub answered HTTP {s}.")),
            }
            let body = resp.bytes().await.map_err(|_| "The connection dropped.".to_string())?;
            if body.len() > MANIFEST_MAX_BYTES {
                return Err("The model manifest is too large.".into());
            }
            serde_json::from_slice(&body).map_err(|_| "Docker Hub sent a manifest NEXUS cannot read.".to_string())
        })
    }

    fn open(&self, url: String, start: u64) -> BoxFut<'static, Result<Opened, DlError>> {
        let client = self.client.clone();
        let tokens = Arc::clone(&self.tokens);
        Box::pin(async move {
            // SECURITY: the first address decides the source; every hop must stay on that source's hosts (CWE-918).
            let Some(source) = source_of_url(&url) else {
                return Err(DlError::Transfer("Only addresses of the supported model sources are downloaded.".into()));
            };
            // NTI-126: a Hugging Face mirror's name must resolve to public addresses right before the request; hops
            // may stay on the mirror or go to the Hub's own hosts (`SourceId::allows_host`).
            if crate::model_sources::is_mirror_url(&url) {
                crate::model_sources::check_mirror_resolves_public(&url)
                    .await
                    .map_err(DlError::Transfer)?;
            }
            let mut u = url::Url::parse(&url).map_err(|_| DlError::Transfer("Bad address.".into()))?;
            let mut hops = 0usize;
            let resp = loop {
                let mut req = client.get(u.clone());
                if start > 0 {
                    req = req.header("range", format!("bytes={start}-"));
                }
                // SECURITY: the registry token goes only to the registry host, never to a CDN hop (CWE-522).
                if source == SourceId::DockerHub && u.host_str() == Some("registry-1.docker.io") {
                    let repo = docker_repo_of(&u).ok_or_else(|| DlError::Transfer("Bad address.".into()))?;
                    let t = docker_token(&client, &tokens, &repo).await?;
                    req = req.bearer_auth(t);
                }
                let r = match tokio::time::timeout(Duration::from_secs(60), req.send()).await {
                    Err(_) => return Err(DlError::Timeout),
                    Ok(Err(_)) => {
                        return Err(DlError::Transfer(format!("{} could not be reached.", source.label())))
                    }
                    Ok(Ok(r)) => r,
                };
                if !r.status().is_redirection() {
                    break r;
                }
                hops += 1;
                let next = r
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|l| u.join(l).ok());
                match next {
                    Some(n) if hops <= MAX_HOPS && source.allows_url(n.as_str()) => u = n,
                    _ => {
                        return Err(DlError::Transfer(format!(
                            "{} redirected outside its own hosts; nothing was saved.",
                            source.label()
                        )))
                    }
                }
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
    /// NTI-118: the source's own reference for the file when its address is not the path (an OCI blob digest
    /// `sha256:<hex>` or a Civitai version id), checked by `model_sources::check_remote`.
    pub remote: Option<String>,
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
    /// NTI-118: where the files come from.
    pub source: SourceId,
    pub repo: RepoId,
    pub revision: String,
    pub label: String,
    /// UIX-25: the folder of a Studio model; None = the library folder of the source and repository.
    pub dir: Option<PathBuf>,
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
            "source": self.source.as_str(),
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
            .map(|f| json!({"path": f.path, "size": f.size, "sha256": f.sha256, "doneSha256": f.done_sha256, "remote": f.remote}))
            .collect::<Vec<_>>());
        if let Some(d) = &self.dir {
            v["dir"] = json!(d);
        }
        v
    }

    fn from_saved(v: &Value) -> Option<Job> {
        let repo = RepoId::parse(v.get("repo")?.as_str()?)?;
        let revision = check_revision(v.get("revision")?.as_str()?)?;
        // Saved before NTI-118: no source means Hugging Face.
        let source = SourceId::parse(v.get("source").and_then(Value::as_str).unwrap_or(""))?;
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
                    // SECURITY: saved state is re-checked like new input (CWE-20).
                    remote: check_remote(source, f.get("remote").and_then(Value::as_str))?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        if files.is_empty() || files.len() > MAX_FILES {
            return None;
        }
        // SECURITY: a saved folder must be a full path without `..`; anything else drops the job (CWE-22, CWE-20).
        let dir = match v.get("dir").and_then(Value::as_str) {
            None => None,
            Some(d) => Some(plain_dir(Path::new(d))?),
        };
        let mut state = JobState::parse(v.get("state")?.as_str()?)?;
        // A job that was running when the app stopped comes back paused.
        if matches!(state, JobState::Running | JobState::Queued) {
            state = JobState::Paused;
        }
        Some(Job {
            id: id.to_string(),
            source,
            repo,
            revision,
            label: v
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(64)
                .collect(),
            dir,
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

/// `d` when it is a full path without `..` parts.
fn plain_dir(d: &Path) -> Option<PathBuf> {
    (d.is_absolute() && !d.components().any(|c| matches!(c, std::path::Component::ParentDir))).then(|| d.to_path_buf())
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
        let me = Arc::new(Downloads {
            root,
            state_file,
            source,
            free,
            min_free,
            jobs: Mutex::new(jobs),
            control: Mutex::new(HashMap::new()),
            worker: tokio::sync::Mutex::new(()),
        });
        // PC finding 2026-12-13: a job paused by a restart showed 0 % while hundreds of MB were on disk, because
        // the saved byte count is only written at file boundaries. Count what is really there instead.
        me.recount_on_disk();
        me
    }

    /// Sets `done_bytes` of every job that is not running from the files on disk: verified files count whole, a
    /// partial file counts its length (capped at the file's size). Reads lengths only (no hashing).
    pub fn recount_on_disk(&self) {
        let mut jobs = lock(&self.jobs);
        for j in jobs.iter_mut().filter(|j| !matches!(j.state, JobState::Running | JobState::Done)) {
            let mut n = 0u64;
            for f in &j.files {
                let done = f.done_sha256.is_some()
                    && self.final_path(j, f).and_then(|p| std::fs::metadata(p).ok()).is_some_and(|m| m.len() == f.size);
                let got = if done {
                    f.size
                } else {
                    std::fs::metadata(self.partial_path(j, f)).map(|m| m.len().min(f.size)).unwrap_or(0)
                };
                n = n.saturating_add(got);
            }
            j.done_bytes = n;
        }
    }

    /// The checked Hub transport, shared with the header-only fit check (NTI-97).
    pub fn source(&self) -> Arc<dyn RangeSource> {
        Arc::clone(&self.source)
    }

    /// The folder files of `repo` go to (validated segments only, CWE-22).
    pub fn job_dir(&self, repo: &RepoId) -> PathBuf {
        self.job_dir_for(SourceId::HuggingFace, repo)
    }

    /// Where a job from `source` is saved: Hugging Face under the manager's root (`.../models/hf`), every other
    /// source in a sibling folder named after it (`.../models/modelscope/<owner>/<name>`), so names from different
    /// sources never collide. Built from validated parts only (CWE-22).
    pub fn job_dir_for(&self, source: SourceId, repo: &RepoId) -> PathBuf {
        let base = match source {
            SourceId::HuggingFace => self.root.clone(),
            other => self.root.parent().map(|p| p.join(other.as_str())).unwrap_or_else(|| self.root.join(other.as_str())),
        };
        base.join(&repo.owner).join(&repo.name)
    }

    /// The folder of a job: its own one (UIX-25), else the library folder of its source and repository.
    fn dir_of(&self, job: &Job) -> PathBuf {
        job.dir.clone().unwrap_or_else(|| self.job_dir_for(job.source, &job.repo))
    }

    /// Where one file of a job ends up; None if it would leave the job folder.
    fn final_path(&self, job: &Job, file: &JobFile) -> Option<PathBuf> {
        let base = self.dir_of(job);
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
        self.dir_of(job).join(PARTIAL_DIR).join(name)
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
        self.get(id).map(|j| self.dir_of(&j))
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
        self.add_from(SourceId::HuggingFace, repo, revision, label, files)
    }

    /// Queues a job from any source (NTI-118). Same checks as [`Downloads::add`], plus: every file of a source
    /// other than Hugging Face must carry a SHA-256, and its remote reference must pass `check_remote`.
    pub fn add_from(
        self: &Arc<Self>,
        source: SourceId,
        repo: RepoId,
        revision: String,
        label: String,
        files: Vec<JobFile>,
    ) -> Result<String, String> {
        self.add_to(None, source, repo, revision, label, files)
    }

    /// Queues a job that is saved in `dir` (UIX-25), or in the library folder when None. Same checks as
    /// [`Downloads::add_from`].
    pub fn add_to(
        self: &Arc<Self>,
        dir: Option<PathBuf>,
        source: SourceId,
        repo: RepoId,
        revision: String,
        label: String,
        files: Vec<JobFile>,
    ) -> Result<String, String> {
        if dir.as_deref().is_some_and(|d| plain_dir(d).is_none()) {
            return Err("The models folder in Settings must be a full path.".into());
        }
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
            // SECURITY: only Hugging Face lists small git files without a hash; every other source hashes all (CWE-494).
            if f.sha256.is_none() && source != SourceId::HuggingFace {
                return Err(format!("{} has no SHA-256 from {}, so NEXUS will not download it.", f.path, source.label()));
            }
            if check_remote(source, f.remote.as_deref()).is_none() {
                return Err("A file in this variant has a reference NEXUS does not accept.".into());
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
                    && j.source == source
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
                source,
                repo,
                revision,
                label: label.chars().take(64).collect(),
                dir,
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
                .unwrap_or_else(|| self.dir_of(&job));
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
                            "{} did not match the SHA-256 that {} lists, so it was deleted. Retry downloads it again.",
                            file.path,
                            job.source.label()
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
        let _ = std::fs::remove_dir(self.dir_of(&job).join(PARTIAL_DIR));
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
        let url = file_url(job.source, &job.repo, &job.revision, &file.path, file.remote.as_deref())
            .ok_or_else(|| Stop::Failed("This file's address could not be built.".into(), false))?;
        // NTI-126: a file with a SHA-256 from the hash list may come from the person's Hugging Face mirror (the
        // hash check below decides whether it is kept). A small file without one (config, tokenizer, chat
        // template) comes from huggingface.co itself, unless the person chose to trust the mirror's file list:
        // otherwise a mirror could change it unseen (CWE-494, NIST SI-7).
        let url = match (job.source, &file.sha256, crate::model_sources::hf_mirror()) {
            (SourceId::HuggingFace, Some(_), Some(_)) => crate::model_sources::route_hf(&url),
            (SourceId::HuggingFace, None, Some(m)) if m.trust_mirror_hashes => crate::model_sources::route_hf(&url),
            _ => url,
        };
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

    /// UIX-25: a job with its own folder saves there, comes back after a restart, and a damaged saved folder drops it.
    #[tokio::test]
    async fn uix25_a_job_can_have_its_own_folder() {
        let d = std::env::temp_dir().join(format!("nexus-uix25-dl-{}", crate::rng::random_hex(8).unwrap()));
        let body = b"voice".to_vec();
        let hub = FakeHub::new(&[("a/v.safetensors", body.clone())]);
        let state = d.join("state").join("downloads.json");
        let make = || Downloads::new(d.join("library"), Some(state.clone()), hub.clone(), Arc::new(|_| Some(1u64 << 40)), 0);
        let m = make();
        let file = |name: &str| JobFile { path: name.into(), size: body.len() as u64, sha256: Some(sha(&body)), done_sha256: None, remote: None };
        let repo = || RepoId::parse("Org/Voice").unwrap();
        let id = m
            .add_to(Some(d.join("models").join("voice")), SourceId::HuggingFace, repo(), "main".into(), "Voice".into(), vec![file("a/v.safetensors")])
            .unwrap();
        for _ in 0..400 {
            if m.get(&id).unwrap().state == JobState::Done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(std::fs::read(d.join("models/voice/a/v.safetensors")).unwrap(), body);
        assert!(!d.join("library").exists(), "nothing in the model library");
        assert_eq!(make().folder_of(&id).unwrap(), d.join("models").join("voice"));
        // SECURITY: a relative folder or one with `..` is refused, new or saved (CWE-22).
        for bad in ["models", "/models/../etc"] {
            assert!(m.add_to(Some(bad.into()), SourceId::HuggingFace, repo(), "main".into(), bad.into(), vec![file("b")]).is_err());
            let mut v: Value = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
            v["jobs"][0]["dir"] = json!(bad);
            assert!(Job::from_saved(&v["jobs"][0]).is_none(), "{bad}");
        }
        std::fs::remove_dir_all(&d).unwrap();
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
                    remote: None,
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

    /// NTI-126: with a Hugging Face mirror, files with a Hub SHA-256 are read from the mirror and still checked
    /// against that hash (a mirror serving other bytes is refused); files without one come from huggingface.co.
    #[tokio::test]
    async fn nti126_mirror_serves_hashed_files_only_and_cannot_swap_bytes() {
        crate::model_sources::set_hf_mirror(Some("https://hub.example.org/hf"), false).unwrap();
        let root = tmp("mirror");
        let good = data(3_000, 7);
        let cfg = b"{}".to_vec();
        // The mirror serves different bytes for the model file than the Hub's hash says.
        let hub = FakeHub::new(&[("m.gguf", data(3_000, 8)), ("config.json", cfg.clone())]);
        let m = mgr(&root, Arc::clone(&hub), 1 << 40);
        let file = |path: &str, size: u64, sha256: Option<String>| JobFile {
            path: path.into(),
            size,
            sha256,
            done_sha256: None,
            remote: None,
        };
        let id = m
            .add(
                repo(),
                "main".into(),
                "Q".into(),
                vec![file("config.json", 2, None), file("m.gguf", 3_000, Some(sha(&good)))],
            )
            .unwrap();
        settle(&m).await;
        let j = m.get(&id).unwrap();
        assert_eq!(j.state, JobState::Failed, "{:?}", j.error);
        assert!(j.mismatch, "the swapped file is refused by its Hub hash");
        assert!(!root.join("models/Org/Model-GGUF/m.gguf").exists());
        let opens: Vec<String> = lock(&hub.opens).iter().map(|(u, _)| u.clone()).collect();
        assert!(
            opens
                .iter()
                .any(|u| u == "https://huggingface.co/Org/Model-GGUF/resolve/main/config.json"),
            "{opens:?}"
        );
        assert!(
            opens
                .iter()
                .any(|u| u == "https://hub.example.org/hf/Org/Model-GGUF/resolve/main/m.gguf"),
            "{opens:?}"
        );
        crate::model_sources::set_hf_mirror(None, false).unwrap();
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
                    remote: None,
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
                    remote: None,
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
                    remote: None,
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
                    remote: None,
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
                    remote: None,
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
        // PC finding 2026-12-13: the restored job shows the bytes already on disk, not 0 %.
        let part = std::fs::metadata(root.join("models/Org/Model-GGUF").join(PARTIAL_DIR).join("m.gguf.part")).unwrap().len();
        assert!(part > 0);
        assert_eq!(m2.get(&id).unwrap().done_bytes, part);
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
                    remote: None,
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
                remote: None,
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
