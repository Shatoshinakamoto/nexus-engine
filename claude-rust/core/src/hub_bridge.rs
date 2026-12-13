//! File: claude-rust/core/src/hub_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the bridge handlers for LM Studio-style model management in NEXUS Desktop (plan rows NTI-31..34, 36, 37
//! of docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md):
//!  - `hub.search {text, format?, sort?}`: Hugging Face search, or "open this repository/file" for an exact id or a
//!    pasted address (NTI-31);
//!  - `hub.repo {repo, revision?}`: details and the variant list with fit badges and the recommended mark (NTI-31);
//!  - `hub.card {repo}`: the model card as plain text (NTI-31);
//!  - `hub.download {repo, revision, variant}` or `{shelf: id}`, `hub.downloads`, `hub.control {id, action}`: the
//!    download manager (NTI-32);
//!  - `hub.shelf`: the curated shelf, memory packs and "Recommended for this PC" (NTI-33);
//!  - `modelPrefs.get`, `modelPrefs.set {model, settings}`, `models.load {model}`, `models.eject {model}`,
//!    `models.loaded`, `models.estimate {path, contextLength}`: My Models (NTI-34);
//!  - `system.stats`: the status bar's RAM / CPU readout (NTI-36);
//!  - `localMcp.fromLink {link}`: reads an "Add to NEXUS" link into a draft for the confirmation card (NTI-37).
//! Rules live in crate::hub, crate::hub_downloads, crate::hub_shelf, crate::model_prefs, crate::sysstats and
//! crate::mcp_link; this file adds the privacy switch, Offline Mode, the native confirmation and the activity log.
//! Inputs: window payloads (untrusted); Hub answers (untrusted); the runtime's answers.
//! Outputs: `{ok, ...}` envelopes; downloads in the models folder; activity-log entries.
//! Security controls:
//!  - Hub reads follow Settings › Privacy "Search model catalogs" (the same switch as the old search; NIST AC-4).
//!  - A download is checked again on this side: the window names a variant id and the file list is rebuilt from a
//!    fresh Hub answer (or the pinned shelf), so the window cannot add files, hashes or paths (CWE-20, CWE-639).
//!    It runs only after a native confirmation naming the repository, variant, size, file count and folder, and it
//!    follows the runtime's Offline Mode like an Ollama pull (one-time exception, fail closed when unreadable);
//!    every decision is audited (NIST AC-3, AU-2, SC-7).
//!  - Loads and ejects go only to the local runtime with a validated model name and a range-checked TTL (CWE-20).
//!  - `localMcp.fromLink` never stores anything; the card's "Add" calls `localMcp.save`, which asks natively.
//!
//! Dependencies: crate::hub, crate::hub_downloads, crate::hub_shelf, crate::model_prefs, crate::sysstats,
//! crate::mcp_link, crate::catalog_search (the Fetcher), crate::agent_auto (memory).

use super::*;
use crate::hub::{self, HubQuery, RepoId};
use crate::hub_downloads::{Downloads, JobFile, ReqwestSource};
use std::path::Path;

const HUB_TIMEOUT: Duration = Duration::from_secs(15);
const TREE_MAX_BYTES: usize = 8 << 20;
const CARD_MAX_BYTES: usize = 512 << 10;

fn hub_bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

fn privacy_off() -> Value {
    json!({ "ok": false, "error": "Model search is turned off in Settings › Privacy (Search model catalogs).", "code": "E_PRIVACY_LOCK" })
}

fn hub_fetch_failure(e: crate::catalog_search::FetchError) -> Value {
    match e {
        crate::catalog_search::FetchError::Timeout => {
            json!({ "ok": false, "error": "Hugging Face did not answer in time.", "code": "E_TIMEOUT" })
        }
        crate::catalog_search::FetchError::TooLarge => {
            json!({ "ok": false, "error": "Hugging Face's answer was too large.", "code": "E_TOO_LARGE" })
        }
        crate::catalog_search::FetchError::Unreachable => {
            json!({ "ok": false, "error": "Hugging Face could not be reached.", "code": "E_UNAVAILABLE" })
        }
    }
}

/// A source that refuses everything (when the TLS backend could not start).
struct NoSource;

impl crate::hub_downloads::RangeSource for NoSource {
    fn open(
        &self,
        _u: String,
        _s: u64,
    ) -> crate::hub_downloads::BoxFut<'static, Result<crate::hub_downloads::Opened, crate::hub_downloads::DlError>>
    {
        Box::pin(async {
            Err(crate::hub_downloads::DlError::Transfer(
                "Downloads are not available in this build.".into(),
            ))
        })
    }
}

/// Path checks for `models.estimate`: a path relative to the runtime's models folder (the runtime contains it
/// again; CWE-22).
fn check_model_path(p: &str) -> Option<String> {
    let ok = !p.is_empty()
        && p.len() <= 1024
        && !p.starts_with('/')
        && !p.starts_with('\\')
        && !p.contains('\\')
        && !p.chars().any(char::is_control)
        && !(p.len() > 1 && p.as_bytes()[1] == b':')
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != "..");
    ok.then(|| p.to_string())
}

impl Bridge {
    /// The download manager (created on first use under `<data dir>`).
    pub(super) fn hub(&self) -> Arc<Downloads> {
        Arc::clone(self.hub.get_or_init(|| {
            let data = self
                .deps
                .develop_dir
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.deps.develop_dir.clone());
            let root = self.deps.home.join(".cache").join("nexus").join("models").join("hf");
            let source: Arc<dyn crate::hub_downloads::RangeSource> = match ReqwestSource::new() {
                Ok(s) => Arc::new(s),
                Err(_) => Arc::new(NoSource),
            };
            Downloads::new(
                root,
                Some(data.join("hub").join("downloads.json")),
                source,
                Arc::new(crate::models::free_bytes),
                crate::limits::MIN_FREE_BYTES_FOR_PULL,
            )
        }))
    }

    fn hub_allowed(&self) -> bool {
        self.deps.config.get().privacy.allow_catalog_search
    }

    async fn hub_json(&self, url: String, max: usize) -> Result<Value, Value> {
        // SECURITY: re-check the fixed host right before the request (CWE-918).
        let ok = url::Url::parse(&url)
            .ok()
            .is_some_and(|u| u.scheme() == "https" && u.host_str() == Some(hub::HUB_HOST));
        if !ok {
            return Err(hub_bad("Refused an address outside huggingface.co."));
        }
        let reply = self
            .deps
            .catalog
            .get(url, HUB_TIMEOUT, max)
            .await
            .map_err(hub_fetch_failure)?;
        if reply.status == 401 || reply.status == 403 {
            return Err(
                json!({ "ok": false, "error": "This repository is gated or private; NEXUS only opens public repositories.", "code": "E_NOT_ALLOWED" }),
            );
        }
        if reply.status == 404 {
            return Err(json!({ "ok": false, "error": "Hugging Face has no such repository.", "code": "E_NOT_FOUND" }));
        }
        if reply.status == 429 {
            return Err(
                json!({ "ok": false, "error": "Hugging Face asked to slow down. Try again in a minute.", "code": "E_BUSY" }),
            );
        }
        if !(200..300).contains(&reply.status) {
            return Err(
                json!({ "ok": false, "error": format!("Hugging Face answered HTTP {}.", reply.status), "code": "E_UNAVAILABLE" }),
            );
        }
        if max == CARD_MAX_BYTES {
            return Ok(Value::String(reply.text));
        }
        serde_json::from_str(&reply.text).map_err(|_| hub_bad("Hugging Face's answer was not JSON."))
    }

    /// `hub.search {text, format?, sort?, author?, capability?}`.
    ///
    /// NTI-116: `author` narrows the search to one Hugging Face publisher (an empty `text` then lists that
    /// publisher's models) and `capability` adds the vision / embedding / tool-use / reasoning filter.
    pub(super) async fn hub_search(&self, p: &Value) -> Result<Value, BridgeError> {
        if !self.hub_allowed() {
            return Ok(privacy_off());
        }
        let Some(author) = hub::check_author(field(p, "author").and_then(Value::as_str).unwrap_or("")) else {
            return Ok(hub_bad("Unknown publisher name."));
        };
        let Some(capability) = hub::check_capability(field(p, "capability").and_then(Value::as_str).unwrap_or(""))
        else {
            return Ok(hub_bad("Unknown capability filter."));
        };
        let text = field(p, "text").and_then(Value::as_str).unwrap_or("");
        // Browsing a publisher needs no words; otherwise the text is read as before.
        let q = if text.trim().is_empty() && author.is_some() {
            HubQuery::Keyword(String::new())
        } else {
            match hub::parse_query(text) {
                Ok(q) => q,
                Err(e) => return Ok(hub_bad(e)),
            }
        };
        let Some(format) = hub::check_format(field(p, "format").and_then(Value::as_str).unwrap_or("")) else {
            return Ok(hub_bad("Unknown format filter."));
        };
        let Some(sort) = hub::check_sort(field(p, "sort").and_then(Value::as_str).unwrap_or("")) else {
            return Ok(hub_bad("Unknown sort order."));
        };
        match q {
            HubQuery::Repo(r) => {
                Ok(json!({ "ok": true, "open": { "repo": r.id(), "revision": "main", "file": null }, "items": [] }))
            }
            HubQuery::File { repo, revision, path } => Ok(
                json!({ "ok": true, "open": { "repo": repo.id(), "revision": revision, "file": path }, "items": [] }),
            ),
            HubQuery::Keyword(k) => {
                let opts = hub::SearchOpts { format, sort, author, capability, limit: hub::MAX_RESULTS };
                match self.hub_json(hub::search_url_with(&k, &opts), 2 << 20).await {
                    Ok(v) => Ok(json!({ "ok": true, "items": hub::normalize_search(&v) })),
                    Err(e) => Ok(e),
                }
            }
        }
    }

    /// `hub.modelYaml {text}` (NTI-117): reads a model.yaml the person opened. Nothing is fetched or saved; the
    /// Hugging Face sources it names open through the usual Discover path.
    ///
    /// Security: size and shape checks in `model_yaml` (CWE-400, CWE-776); the text never reaches a shell or a URL.
    pub(super) fn hub_model_yaml(&self, p: &Value) -> Value {
        match field(p, "text").and_then(Value::as_str) {
            Some(t) => crate::model_yaml::summarize(t),
            None => hub_bad("Pass the model.yaml text."),
        }
    }

    /// `hub.publishers {}`: the one-click publisher picks (NTI-116). Works offline (a fixed list).
    pub(super) fn hub_publishers(&self) -> Value {
        let rows: Vec<Value> =
            hub::PUBLISHER_PICKS.iter().map(|(name, about)| json!({ "name": name, "about": about })).collect();
        json!({ "ok": true, "publishers": rows })
    }

    fn repo_arg(p: &Value) -> Result<(RepoId, String), Value> {
        let repo = field(p, "repo")
            .and_then(Value::as_str)
            .and_then(RepoId::parse)
            .ok_or_else(|| hub_bad("Unknown repository."))?;
        let rev = field(p, "revision").and_then(Value::as_str).unwrap_or("main");
        let rev = hub::check_revision(rev).ok_or_else(|| hub_bad("Unknown revision."))?;
        Ok((repo, rev))
    }

    /// Fetches a repository's files at `rev` and builds its variants.
    async fn hub_variants(&self, repo: &RepoId, rev: &str) -> Result<Vec<Value>, Value> {
        let tree = self.hub_json(hub::tree_url(repo, rev), TREE_MAX_BYTES).await?;
        let files = hub::parse_tree(&tree);
        let avail = crate::agent_auto::memory().map(|m| m.available);
        Ok(hub::variants(&files, avail, crate::hub_shelf::SHELF_CTX))
    }

    /// `hub.repo {repo, revision?}`.
    pub(super) async fn hub_repo(&self, p: &Value) -> Result<Value, BridgeError> {
        if !self.hub_allowed() {
            return Ok(privacy_off());
        }
        let (repo, rev) = match Self::repo_arg(p) {
            Ok(x) => x,
            Err(e) => return Ok(e),
        };
        let info = match self.hub_json(hub::info_url(&repo), 2 << 20).await {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        let details = hub::normalize_info(&repo, &info);
        if details["gated"] == true {
            return Ok(
                json!({ "ok": true, "repo": details, "variants": [], "note": "This repository is gated: accept its terms on huggingface.co. NEXUS downloads public repositories only." }),
            );
        }
        match self.hub_variants(&repo, &rev).await {
            Ok(v) => Ok(
                json!({ "ok": true, "repo": details, "revision": rev, "variants": v, "memory": crate::sysstats::read() }),
            ),
            Err(e) => Ok(e),
        }
    }

    /// `hub.card {repo, revision?}`: plain text only.
    pub(super) async fn hub_card(&self, p: &Value) -> Result<Value, BridgeError> {
        if !self.hub_allowed() {
            return Ok(privacy_off());
        }
        let (repo, rev) = match Self::repo_arg(p) {
            Ok(x) => x,
            Err(e) => return Ok(e),
        };
        match self.hub_json(hub::card_url(&repo, &rev), CARD_MAX_BYTES).await {
            Ok(Value::String(t)) => Ok(json!({ "ok": true, "text": hub::card_text(&t) })),
            Ok(_) => Ok(hub_bad("No model card.")),
            Err(e) => Ok(e),
        }
    }

    /// `hub.fit {repo, revision?, variant, contextLength?}` (NTI-97): the fit badge from the variant's GGUF header
    /// on the NEXUS layout (resident bytes + KV cache at the chosen context), like `nexus-fit`. Reads only the
    /// header and tensor table of each shard (never tensor data); the variant is looked up in a fresh Hub answer.
    pub(super) async fn hub_fit(&self, p: &Value) -> Result<Value, BridgeError> {
        if !self.hub_allowed() {
            return Ok(privacy_off());
        }
        let (repo, rev) = match Self::repo_arg(p) {
            Ok(x) => x,
            Err(e) => return Ok(e),
        };
        let Some(vid) = field(p, "variant").and_then(Value::as_str).filter(|s| s.len() <= 600) else {
            return Ok(hub_bad("Pick a variant."));
        };
        // SECURITY: the same context range as the runtime's fit route (1..=1,048,576, CWE-20).
        let ctx = match field(p, "contextLength") {
            None | Some(Value::Null) => crate::hub_shelf::SHELF_CTX,
            Some(v) => match v.as_u64().filter(|c| (1..=1_048_576).contains(c)) {
                Some(c) => c,
                None => return Ok(hub_bad("Context length must be 1 to 1,048,576.")),
            },
        };
        let variants = match self.hub_variants(&repo, &rev).await {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        let Some(v) = variants.into_iter().find(|v| v["id"] == vid) else {
            return Ok(hub_bad("That variant is not in this repository."));
        };
        if v["kind"] != "gguf" {
            return Ok(hub_bad(
                "Exact fit reads GGUF headers only; this variant keeps the file-size estimate.",
            ));
        }
        let files: Vec<(String, u64)> = v["files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| Some((f["path"].as_str()?.to_string(), f["size"].as_u64()?)))
            .filter(|(p, _)| p.to_ascii_lowercase().ends_with(".gguf"))
            .collect();
        // SECURITY: a split set reads one header per shard; capped so one click cannot fan out (CWE-400).
        if files.is_empty() || files.len() > 64 {
            return Ok(hub_bad("This variant has no GGUF file NEXUS can read."));
        }
        let source = self.hub().source();
        let mut parts = Vec::new();
        let mut read = 0u64;
        for (path, size) in &files {
            match crate::gguf_head::fetch_facts(source.as_ref(), hub::resolve_url(&repo, &rev, path), *size).await {
                Ok((f, n)) => {
                    parts.push(f);
                    read = read.saturating_add(n);
                }
                Err(e) => return Ok(json!({ "ok": false, "error": e, "code": "E_UNAVAILABLE" })),
            }
        }
        let Some(f) = crate::gguf_head::sum_facts(&parts) else {
            return Ok(hub_bad("No header was read."));
        };
        let avail = crate::agent_auto::memory().map(|m| m.available);
        let verdict = avail.map(|a| hub::fit_verdict(f.resident_bytes, f.kv_bytes_per_token, ctx, a));
        Ok(json!({
            "ok": true,
            "fit": verdict.map(|v| json!({ "verdict": v, "badge": hub::fit_badge(v), "basis": "gguf-header", "ctx": ctx })),
            "facts": {
                "arch": f.arch,
                "params": f.params,
                "residentBytes": f.resident_bytes,
                "kvBytesPerToken": f.kv_bytes_per_token,
                "kvBytesAtCtx": f.kv_bytes_per_token.saturating_mul(ctx),
                "headerBytesRead": read,
            },
        }))
    }

    /// `hub.download {repo, revision, variant}` or `{shelf}`: rebuilds the file list here, asks, then queues.
    pub(super) async fn hub_download(&self, p: &Value) -> Result<Value, BridgeError> {
        if !self.hub_allowed() {
            return Ok(privacy_off());
        }
        let (repo, rev, label, files, pinned) = if let Some(sid) = field(p, "shelf").and_then(Value::as_str) {
            let shelf = match crate::hub_shelf::shelf() {
                Ok(s) => s,
                Err(e) => return Ok(hub_bad(e)),
            };
            let Some(e) = shelf.into_iter().find(|e| e.id == sid) else {
                return Ok(hub_bad("Unknown shelf entry."));
            };
            (e.repo, e.revision, e.label, e.files, true)
        } else {
            let (repo, rev) = match Self::repo_arg(p) {
                Ok(x) => x,
                Err(e) => return Ok(e),
            };
            let Some(vid) = field(p, "variant").and_then(Value::as_str).filter(|s| s.len() <= 600) else {
                return Ok(hub_bad("Pick a variant to download."));
            };
            let variants = match self.hub_variants(&repo, &rev).await {
                Ok(v) => v,
                Err(e) => return Ok(e),
            };
            // SECURITY: the variant is looked up in a fresh Hub answer; the window's own file list is never used.
            let Some(v) = variants.into_iter().find(|v| v["id"] == vid) else {
                return Ok(hub_bad("That variant is not in this repository."));
            };
            if v["loadable"] != true {
                return Ok(hub_bad(
                    "Pickle files are never downloaded: they can run code when loaded.",
                ));
            }
            let mut list: Vec<JobFile> = Vec::new();
            for f in v["files"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(v["projectors"].as_array().into_iter().flatten())
            {
                list.push(JobFile {
                    path: f["path"].as_str().unwrap_or("").to_string(),
                    size: f["size"].as_u64().unwrap_or(0),
                    sha256: f["sha256"].as_str().map(str::to_string),
                    done_sha256: None,
                });
            }
            (repo, rev, v["label"].as_str().unwrap_or("").to_string(), list, false)
        };
        let size: u64 = files.iter().map(|f| f.size).sum();
        let offline = match self.offline_state().await {
            OfflineState::Off => false,
            OfflineState::On => true,
            OfflineState::Unreadable => {
                self.audit(NewAuditEntry {
                    action: "hub.download".into(),
                    target: utf16_prefix(&format!("{} {label}", repo.id()), 160),
                    decision: "declined".into(),
                    detail: "Refused: the runtime's Offline Mode could not be read".into(),
                    digest: NO_DIGEST.into(),
                })
                .await;
                return Ok(
                    json!({ "ok": false, "error": "The runtime did not say whether Offline Mode is on, so nothing was downloaded.", "code": "E_UNAVAILABLE" }),
                );
            }
        };
        let folder = self.hub().job_dir(&repo);
        let mut detail = vec![
            format!(
                "{} file(s), about {:.2} GB, from huggingface.co.",
                files.len(),
                size as f64 / 1e9
            ),
            format!("Saved to {}.", folder.display()),
            "Each file is checked against the SHA-256 the Hub lists before it is kept.".into(),
        ];
        if pinned {
            detail.push("From the NEXUS shelf: files and hashes are pinned to a reviewed commit.".into());
        }
        if offline {
            detail.insert(
                0,
                "Offline Mode is on. Allowing this download is a one-time exception; Offline Mode stays on.".into(),
            );
        }
        let req = crate::describe::ApprovalRequest {
            action: "hub.download".into(),
            target: utf16_prefix(&format!("{} {label}", repo.id()), 160),
            title: format!(
                "Download {} ({label}) from Hugging Face?",
                crate::describe::quote(&repo.id(), 120)
            ),
            detail,
            body: json!({ "repo": repo.id(), "revision": rev, "label": label, "files": files.iter().map(|f| json!({"path": f.path, "sha256": f.sha256})).collect::<Vec<_>>(), "offlineException": offline }),
            allow_label: Some("Download".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was downloaded."));
        }
        let target = utf16_prefix(&format!("{} {label}", repo.id()), 160);
        match self.hub().add(repo, rev, label, files) {
            Ok(id) => {
                self.audit(NewAuditEntry {
                    action: "hub.download".into(),
                    target,
                    decision: "allowed".into(),
                    detail: "Queued".into(),
                    digest: answer.digest,
                })
                .await;
                Ok(json!({ "ok": true, "id": id }))
            }
            Err(e) => {
                self.audit(NewAuditEntry {
                    action: "hub.download".into(),
                    target,
                    decision: "failed".into(),
                    detail: utf16_prefix(&e, 200),
                    digest: answer.digest,
                })
                .await;
                Ok(hub_bad(e))
            }
        }
    }

    /// `hub.downloads`.
    pub(super) fn hub_downloads(&self) -> Value {
        json!({ "ok": true, "jobs": self.hub().list() })
    }

    /// `hub.control {id, action}`: pause / resume / retry / cancel / remove.
    pub(super) async fn hub_control(&self, p: &Value) -> Result<Value, BridgeError> {
        let id = field(p, "id").and_then(Value::as_str).unwrap_or("");
        let action = field(p, "action").and_then(Value::as_str).unwrap_or("");
        if !["pause", "resume", "retry", "cancel", "remove"].contains(&action) {
            return Ok(hub_bad("Unknown download action."));
        }
        // Resuming sends requests again: it follows the privacy switch like a new download.
        if matches!(action, "resume" | "retry") && !self.hub_allowed() {
            return Ok(privacy_off());
        }
        match self.hub().control(id, action) {
            Ok(()) => {
                if action == "cancel" || action == "remove" {
                    self.audit(NewAuditEntry {
                        action: format!("hub.{action}"),
                        target: utf16_prefix(id, 32),
                        decision: "allowed".into(),
                        detail: "Download stopped and partial files removed".into(),
                        digest: NO_DIGEST.into(),
                    })
                    .await;
                }
                Ok(json!({ "ok": true }))
            }
            Err(e) => Ok(hub_bad(e)),
        }
    }

    /// `hub.shelf`: works with no network.
    pub(super) fn hub_shelf(&self) -> Value {
        let shelf = match crate::hub_shelf::shelf() {
            Ok(s) => s,
            Err(e) => return hub_bad(e),
        };
        let mem = crate::agent_auto::memory();
        let avail = mem.map(|m| m.available);
        json!({
            "ok": true,
            "entries": shelf.iter().map(|e| e.to_value(avail)).collect::<Vec<_>>(),
            "packs": crate::hub_shelf::packs(&shelf),
            "recommended": avail.map(|a| crate::hub_shelf::recommended(&shelf, a)).unwrap_or_default(),
            "memory": { "total": mem.map(|m| m.total), "available": avail },
        })
    }

    fn prefs_path(&self) -> PathBuf {
        let data = self
            .deps
            .develop_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.deps.develop_dir.clone());
        data.join("models").join("load-settings.json")
    }

    /// `modelPrefs.get`: every model's saved settings.
    pub(super) async fn model_prefs_get(&self) -> Result<Value, BridgeError> {
        let path = self.prefs_path();
        let map = blocking(move || Ok(crate::model_prefs::load(&path))).await?;
        Ok(json!({ "ok": true, "models": map }))
    }

    /// `modelPrefs.set {model, settings}`: saves (or with `{}` clears) one model's settings. Local app data only,
    /// nothing runs, so no dialog; recorded in the activity log.
    pub(super) async fn model_prefs_set(&self, p: &Value) -> Result<Value, BridgeError> {
        let model = field(p, "model").and_then(Value::as_str).unwrap_or("").to_string();
        let settings = field(p, "settings").cloned().unwrap_or(Value::Null);
        let path = self.prefs_path();
        let m2 = model.clone();
        match blocking(move || Ok(crate::model_prefs::set(&path, &m2, &settings))).await? {
            Ok(s) => {
                self.audit(NewAuditEntry {
                    action: "modelPrefs.set".into(),
                    target: utf16_prefix(&model, 200),
                    decision: "allowed".into(),
                    detail: "Saved per-model load settings".into(),
                    digest: NO_DIGEST.into(),
                })
                .await;
                Ok(json!({ "ok": true, "settings": s }))
            }
            Err(e) => Ok(hub_bad(e)),
        }
    }

    async fn runtime_post(&self, path: &str, body: Value, timeout_ms: u64) -> Value {
        let svc = self.service(ServiceId::Runtime);
        if !svc.state.is_up() {
            return json!({ "ok": false, "error": "The Runtime is not running. Start it on Home first.", "code": "E_UNAVAILABLE" });
        }
        let mut req = HttpRequest::new(
            svc.port,
            if body.is_null() { "GET" } else { "POST" },
            path.to_string(),
            if body.is_null() { None } else { Some(body) },
        );
        req.timeout = Duration::from_millis(timeout_ms);
        match self.deps.http.request(req).await {
            Ok(r) if (200..300).contains(&r.status) => match reply_data(&r) {
                Ok(d) => json!({ "ok": true, "data": d }),
                Err(e) => failure(&e),
            },
            Ok(r) => {
                let e = reply_error(&r);
                json!({ "ok": false, "error": e.message, "code": e.code.as_str(), "status": r.status })
            }
            Err(e) => failure(&e),
        }
    }

    /// `models.load {model}`: loads in the runtime with the model's saved TTL.
    pub(super) async fn models_load(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(model) = field(p, "model")
            .and_then(Value::as_str)
            .filter(|m| crate::model_prefs::is_model_name(m))
        else {
            return Ok(hub_bad("Unknown model name."));
        };
        let path = self.prefs_path();
        let map = blocking(move || Ok(crate::model_prefs::load(&path))).await?;
        let ttl = map
            .get(model)
            .and_then(|s| s.get("ttlSeconds"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok(self
            .runtime_post(
                "/api/generate",
                json!({ "model": model, "nexus_ttl_secs": ttl }),
                LONG_CALL_TIMEOUT_MS,
            )
            .await)
    }

    /// `models.eject {model}`: Ollama `keep_alive: 0` (unload now).
    pub(super) async fn models_eject(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(model) = field(p, "model")
            .and_then(Value::as_str)
            .filter(|m| crate::model_prefs::is_model_name(m))
        else {
            return Ok(hub_bad("Unknown model name."));
        };
        Ok(self
            .runtime_post(
                "/api/generate",
                json!({ "model": model, "keep_alive": 0 }),
                CALL_TIMEOUT_MS,
            )
            .await)
    }

    /// `models.loaded`: the runtime's `/api/ps` (names, sizes, `expires_at`).
    pub(super) async fn models_loaded(&self) -> Result<Value, BridgeError> {
        Ok(self.runtime_post("/api/ps", Value::Null, CALL_TIMEOUT_MS).await)
    }

    /// `models.estimate {path, contextLength?}`: the runtime's fit estimate at that context length, before loading.
    pub(super) async fn models_estimate(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(path) = field(p, "path").and_then(Value::as_str).and_then(check_model_path) else {
            return Ok(hub_bad("Unknown model file."));
        };
        let ctx = match field(p, "contextLength") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().filter(|n| (256..=1 << 20).contains(n)) {
                Some(n) => Some(n),
                None => return Ok(hub_bad("contextLength must be 256 to 1,048,576.")),
            },
        };
        let enc: String = url::form_urlencoded::byte_serialize(path.as_bytes()).collect();
        let q = match ctx {
            Some(c) => format!("/nexus/models/fit?path={enc}&context_len={c}"),
            None => format!("/nexus/models/fit?path={enc}"),
        };
        Ok(self.runtime_post(&q, Value::Null, CALL_TIMEOUT_MS).await)
    }

    /// `localMcp.fromLink {link}`: a draft for the confirmation card; never saves (NTI-37).
    pub(super) async fn local_mcp_from_link(&self, p: &Value) -> Result<Value, BridgeError> {
        let link = field(p, "link").and_then(Value::as_str).unwrap_or("");
        match crate::mcp_link::read_link(link) {
            Ok(v) => {
                self.audit(NewAuditEntry {
                    action: "localMcp.fromLink".into(),
                    target: utf16_prefix(v["draft"]["id"].as_str().or(v["host"].as_str()).unwrap_or("link"), 80),
                    decision: "previewed".into(),
                    detail: "Read an Add to NEXUS link (nothing saved)".into(),
                    digest: NO_DIGEST.into(),
                })
                .await;
                let mut out = v;
                out["ok"] = json!(true);
                Ok(out)
            }
            Err(e) => Ok(hub_bad(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::check_model_path;

    #[test]
    fn estimate_paths() {
        assert!(check_model_path("hf/Org/M/m.gguf").is_some());
        for bad in ["", "/etc/passwd", "..\\x", "a/../b", "C:/x", "a//b", "a\u{0}b"] {
            assert!(check_model_path(bad).is_none(), "{bad:?}");
        }
    }
}
