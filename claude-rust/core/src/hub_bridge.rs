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
//!  - `modelPrefs.get`, `modelPrefs.set {model, settings}`, `models.load {model}`, `models.eject {model, source?}`,
//!    `models.loaded`, `models.estimate {path, contextLength}`: My Models (NTI-34);
//!  - `system.stats`: the status bar's RAM / CPU readout (NTI-36);
//!  - `localMcp.fromLink {link}`: reads an "Add to NEXUS" link into a draft for the confirmation card (NTI-37);
//!  - `models.import {mode?, publisher?, model?}`: import local model files after a native dialog and confirmation
//!    (NTI-128, crate::model_import).
//!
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
use crate::hub_downloads::{Downloads, ReqwestSource};
use crate::model_sources::SourceId;
use std::path::Path;

const HUB_TIMEOUT: Duration = Duration::from_secs(15);
use crate::model_resolve::CARD_MAX_BYTES;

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

/// The bridge envelope for a shared-resolver refusal (crate::model_resolve).
fn resolve_failure(e: crate::model_resolve::ResolveError) -> Value {
    json!({ "ok": false, "error": e.message, "code": e.code })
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
            // PC finding 2026-12-13: downloads go to the model library folder chosen in Settings (another drive),
            // read once when the download manager starts (a change applies at the next app start).
            let root = self.deps.config.get().model_library(&self.deps.home).join("hf");
            // NTI-126 / NTI-137: Hugging Face mirror from saved Desktop settings, else HF_ENDPOINT.
            let cfg = self.deps.config.get();
            if let Some(mirror) = cfg.hf_mirror.as_deref() {
                if let Err(e) = crate::model_sources::set_hf_mirror(Some(mirror), cfg.hf_mirror_trust_hashes) {
                    eprintln!("[nexus] Discover: hfMirror ignored: {e}");
                }
            } else {
                match crate::model_sources::init_hf_mirror_from_env() {
                    Ok(Some(base)) => eprintln!("[nexus] Discover: Hugging Face through the mirror {base}"),
                    Ok(None) => {}
                    Err(e) => eprintln!("[nexus] Discover: {e}"),
                }
            }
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
        self.source_json(SourceId::HuggingFace, url, max).await
    }

    /// GETs a JSON (or, for model cards, text) answer from one model source (NTI-118).
    ///
    /// Security: the address must be https on that source's own hosts, re-checked right before the request
    /// (CWE-918); the answer is size-capped by the fetcher (CWE-400).
    async fn source_json(&self, source: SourceId, url: String, max: usize) -> Result<Value, Value> {
        self.resolver().json(source, url, max).await.map_err(resolve_failure)
    }

    /// The shared source side (crate::model_resolve), also used by `nexus get` (NTI-129).
    fn resolver(&self) -> crate::model_resolve::Resolver<'_> {
        crate::model_resolve::Resolver {
            fetcher: self.deps.catalog.as_ref(),
            transport: self.hub().source(),
            mature: self.deps.config.get().privacy.allow_mature_models,
        }
    }

    /// `hub.search {text, format?, sort?, author?, capability?}`.
    ///
    /// NTI-116: `author` narrows the search to one Hugging Face publisher (an empty `text` then lists that
    /// publisher's models) and `capability` adds the vision / embedding / tool-use / reasoning filter.
    pub(super) async fn hub_search(&self, p: &Value) -> Result<Value, BridgeError> {
        // NTI-124: curated collections are searched offline (no request, so the catalog privacy switch does not
        // apply); opening a row reads Hugging Face like any other row.
        if field(p, "source").and_then(Value::as_str) == Some("localai") {
            return Ok(Self::collection_search(p));
        }
        if !self.hub_allowed() {
            return Ok(privacy_off());
        }
        // NTI-125: the Cloud tab (OpenRouter's public catalog); models are used through a Connection.
        if field(p, "source").and_then(Value::as_str) == Some("cloud") {
            return Ok(self.cloud_search(p).await);
        }
        // NTI-123: Kaggle Models, search only (no SHA-256 published, so downloads happen on Kaggle).
        if field(p, "source").and_then(Value::as_str) == Some("kaggle") {
            return Ok(self.kaggle_search(p).await);
        }
        let Some(author) = hub::check_author(field(p, "author").and_then(Value::as_str).unwrap_or("")) else {
            return Ok(hub_bad("Unknown publisher name."));
        };
        let Some(capability) = hub::check_capability(field(p, "capability").and_then(Value::as_str).unwrap_or(""))
        else {
            return Ok(hub_bad("Unknown capability filter."));
        };
        let text = field(p, "text").and_then(Value::as_str).unwrap_or("");
        let source = match Self::source_arg(p) {
            Ok(s) => s,
            Err(e) => return Ok(e),
        };
        // NTI-127: the filters beyond the source's own search, checked before any request.
        let post = match crate::discover_filters::parse(p) {
            Ok(f) => f,
            Err(e) => return Ok(hub_bad(e)),
        };
        let ungated = field(p, "ungated").and_then(Value::as_bool).unwrap_or(false);
        // NTI-120: Ollama is pulled by name only (no ollama.com search: its terms bar automated access).
        if source == SourceId::Ollama {
            return Ok(match crate::source_ollama::parse_name(text) {
                Some((r, tag)) => json!({ "ok": true, "open": { "source": "ollama", "repo": r.id(), "revision": tag, "file": null }, "items": [] }),
                None => hub_bad(crate::source_ollama::NO_SEARCH),
            });
        }
        // NTI-122: Civitai image models. Mature (18+) rows are hidden unless the person switched them on in Settings;
        // content that crate::source_civitai locks is never shown.
        if source == SourceId::Civitai {
            if let Some((r, version)) = crate::source_civitai::parse_address(text) {
                let rev = version.map_or_else(|| "main".to_string(), |v| v.to_string());
                return Ok(json!({ "ok": true, "open": { "source": "civitai", "repo": r.id(), "revision": rev, "file": null }, "items": [] }));
            }
            let Some(format) = hub::check_format(field(p, "format").and_then(Value::as_str).unwrap_or("")) else {
                return Ok(hub_bad("Unknown format filter."));
            };
            // Civitai serves image models as safetensors only: other formats and capabilities have no rows there.
            if !crate::source_civitai::serves(capability) || !matches!(format, None | Some("safetensors") | Some("lora")) {
                return Ok(json!({ "ok": true, "items": [], "hidden": 0 }));
            }
            let words = text.trim();
            // SECURITY: the same keyword rules as the other sources (length, characters) (CWE-20).
            let words = if words.is_empty() {
                String::new()
            } else {
                match hub::parse_query(words) {
                    Ok(HubQuery::Keyword(k)) => k,
                    Ok(_) => return Ok(hub_bad("Civitai models are opened by their civitai.com/models address.")),
                    Err(e) => return Ok(hub_bad(e)),
                }
            };
            let Some(sort) = hub::check_sort(field(p, "sort").and_then(Value::as_str).unwrap_or("")) else {
                return Ok(hub_bad("Unknown sort order."));
            };
            let opts = hub::SearchOpts { format, sort, author, capability, limit: hub::MAX_RESULTS, ..Default::default() };
            return match self.source_json(source, crate::source_civitai::search_url(&words, &opts, self.deps.config.get().privacy.allow_mature_models), 4 << 20).await {
                Ok(v) => {
                    let (rows, locked) = crate::source_civitai::normalize_search(&v, self.deps.config.get().privacy.allow_mature_models);
                    let mut out = Self::filtered(rows, &post);
                    out["lockedHidden"] = json!(locked);
                    Ok(out)
                }
                Err(e) => Ok(e),
            };
        }
        // NTI-121: Docker Hub (`ai/` models only): a pasted address or `ai/<name>` opens it, words search it.
        if source == SourceId::DockerHub {
            if let Some((r, _tag)) = crate::source_docker::parse_address(text) {
                return Ok(json!({ "ok": true, "open": { "source": "dockerhub", "repo": r.id(), "revision": "main", "file": null }, "items": [] }));
            }
            let words = text.trim();
            if let Some(r) = RepoId::parse(words).filter(crate::source_docker::in_namespace) {
                return Ok(json!({ "ok": true, "open": { "source": "dockerhub", "repo": r.id(), "revision": "main", "file": null }, "items": [] }));
            }
            // SECURITY: the same keyword rules as the other sources (length, characters) (CWE-20).
            // An empty box lists Docker's models by pulls.
            let words = if words.is_empty() {
                String::new()
            } else {
                match hub::parse_query(words) {
                    Ok(HubQuery::Keyword(k)) => k,
                    Ok(_) => return Ok(hub_bad("Docker Hub models are opened as ai/<name>.")),
                    Err(e) => return Ok(hub_bad(e)),
                }
            };
            let Some(sort) = hub::check_sort(field(p, "sort").and_then(Value::as_str).unwrap_or("")) else {
                return Ok(hub_bad("Unknown sort order."));
            };
            let opts = hub::SearchOpts { sort, capability, limit: hub::MAX_RESULTS, ..Default::default() };
            return match self.source_json(source, crate::source_docker::search_url(&words, &opts), 2 << 20).await {
                Ok(v) => Ok(Self::filtered(crate::source_docker::normalize_search(&v), &post)),
                Err(e) => Ok(e),
            };
        }
        // A pasted ModelScope address opens that repository (checked before the Hugging Face reader, which refuses
        // other hosts).
        if source == SourceId::ModelScope {
            if let Some(r) = crate::source_modelscope::parse_address(text) {
                return Ok(json!({ "ok": true, "open": { "source": "modelscope", "repo": r.id(), "revision": crate::source_modelscope::DEFAULT_REVISION, "file": null }, "items": [] }));
            }
        }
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
        if source == SourceId::ModelScope {
            let words = match &q {
                HubQuery::Keyword(k) => k.clone(),
                // A pasted huggingface.co address still opens on Hugging Face (the reader accepts only that host).
                HubQuery::Repo(_) | HubQuery::File { .. } if text.trim_start().starts_with("https://") => {
                    return Ok(self.hf_open(q));
                }
                // `owner/name` opens the ModelScope repository, as it does on Hugging Face.
                HubQuery::Repo(r) | HubQuery::File { repo: r, .. } => {
                    let rev = crate::source_modelscope::DEFAULT_REVISION;
                    return Ok(json!({ "ok": true, "open": { "source": "modelscope", "repo": r.id(), "revision": rev, "file": null }, "items": [] }));
                }
            };
            let opts = hub::SearchOpts {
                format,
                sort,
                author,
                capability,
                limit: hub::MAX_RESULTS,
                licence: post.source_licence(),
                ungated,
            };
            return match self.source_json(source, crate::source_modelscope::search_url(&words, &opts), 2 << 20).await {
                Ok(v) => Ok(Self::filtered(crate::source_modelscope::normalize_search(&v), &post)),
                Err(e) => Ok(e),
            };
        }
        match q {
            HubQuery::Repo(_) | HubQuery::File { .. } => Ok(self.hf_open(q)),
            HubQuery::Keyword(k) => {
                let opts = hub::SearchOpts {
                    format,
                    sort,
                    author,
                    capability,
                    limit: hub::MAX_RESULTS,
                    licence: post.source_licence(),
                    ungated,
                };
                match self.hub_json(hub::search_url_with(&k, &opts), 2 << 20).await {
                    Ok(v) => Ok(Self::filtered(hub::normalize_search(&v), &post)),
                    Err(e) => Ok(e),
                }
            }
        }
    }

    /// NTI-121: the weight and config files of a Docker Hub tag, read from its registry manifest.
    /// Reads one Civitai model (NTI-122). Only `civitai/<id>` repositories have an address.
    async fn civitai_model(&self, repo: &RepoId) -> Result<Value, Value> {
        self.resolver().civitai_model(repo).await.map_err(resolve_failure)
    }

    /// The search answer after the NTI-127 filters: kept rows (each with `estQ4Bytes` and `fit`) and the number
    /// the filters hid, so the window can say so.
    /// `hub.search {source: "cloud", text?, capability?, sort?, openWeight?, free?}` (NTI-125): OpenRouter's catalog.
    ///
    /// Security: only the fixed catalog address is requested (crate::source_openrouter::MODELS_URL), with no key
    /// and nothing from the window in it (CWE-918); the answer is size-capped by the fetcher (CWE-400).
    async fn cloud_search(&self, p: &Value) -> Value {
        use crate::source_openrouter as or;
        let Some(capability) = hub::check_capability(field(p, "capability").and_then(Value::as_str).unwrap_or(""))
        else {
            return hub_bad("Unknown capability filter.");
        };
        let Some(sort) = hub::check_sort(field(p, "sort").and_then(Value::as_str).unwrap_or("")) else {
            return hub_bad("Unknown sort order.");
        };
        let text = field(p, "text").and_then(Value::as_str).unwrap_or("");
        // SECURITY: the same length and character rules as the other searches (CWE-20).
        let words = if text.trim().is_empty() {
            String::new()
        } else {
            match hub::parse_query(text) {
                Ok(HubQuery::Keyword(k)) => k,
                Ok(HubQuery::Repo(r) | HubQuery::File { repo: r, .. }) => r.id(),
                Err(e) => return hub_bad(e),
            }
        };
        let f = or::CloudFilter {
            open_weight: field(p, "openWeight").and_then(Value::as_bool).unwrap_or(false),
            free: field(p, "free").and_then(Value::as_bool).unwrap_or(false),
        };
        let reply = match self.deps.catalog.get(or::MODELS_URL.to_string(), HUB_TIMEOUT, or::MAX_ANSWER_BYTES).await {
            Ok(r) => r,
            Err(e) => return hub_fetch_failure(e),
        };
        if !(200..300).contains(&reply.status) {
            return json!({ "ok": false, "error": format!("OpenRouter answered HTTP {}.", reply.status), "code": "E_UNAVAILABLE" });
        }
        let Ok(v) = serde_json::from_str::<Value>(&reply.text) else {
            return hub_bad("OpenRouter's answer was not JSON.");
        };
        let items = or::search(or::normalize(&v), &words, capability, f, sort);
        json!({ "ok": true, "items": items, "hidden": 0, "connection": { "name": "OpenRouter", "baseUrl": or::API_BASE, "keyName": or::KEY_NAME } })
    }

    /// `hub.search {source: "kaggle", text}` (NTI-123): Kaggle's public model search, rows with licences,
    /// frameworks, GGUF variations and the model's Kaggle page. Security: one fixed host; the words pass the same
    /// checks as other searches and are one encoded query value (CWE-20, CWE-918); the answer is size-capped.
    async fn kaggle_search(&self, p: &Value) -> Value {
        use crate::source_kaggle as kg;
        let text = field(p, "text").and_then(Value::as_str).unwrap_or("");
        let words = if text.trim().is_empty() {
            String::new()
        } else {
            match hub::parse_query(text) {
                Ok(HubQuery::Keyword(k)) => k,
                Ok(HubQuery::Repo(r) | HubQuery::File { repo: r, .. }) => r.id(),
                Err(e) => return hub_bad(e),
            }
        };
        let reply = match self
            .deps
            .catalog
            .get(kg::search_url(&words), HUB_TIMEOUT, kg::MAX_ANSWER_BYTES)
            .await
        {
            Ok(r) => r,
            Err(e) => return hub_fetch_failure(e),
        };
        if !(200..300).contains(&reply.status) {
            return json!({ "ok": false, "error": format!("Kaggle answered HTTP {}.", reply.status), "code": "E_UNAVAILABLE" });
        }
        let Ok(v) = serde_json::from_str::<Value>(&reply.text) else {
            return hub_bad("Kaggle's answer was not JSON.");
        };
        json!({ "ok": true, "items": kg::normalize(&v), "hidden": 0 })
    }

    /// `hub.search {source: "localai", ...}` (NTI-124): the LocalAI gallery collection, offline.
    fn collection_search(p: &Value) -> Value {
        let Some(capability) = hub::check_capability(field(p, "capability").and_then(Value::as_str).unwrap_or(""))
        else {
            return hub_bad("Unknown capability filter.");
        };
        let Some(format) = hub::check_format(field(p, "format").and_then(Value::as_str).unwrap_or("")) else {
            return hub_bad("Unknown format filter.");
        };
        let post = match crate::discover_filters::parse(p) {
            Ok(f) => f,
            Err(e) => return hub_bad(e),
        };
        let text = field(p, "text").and_then(Value::as_str).unwrap_or("");
        // SECURITY: the same length and character rules as the online searches (CWE-20).
        let words = if text.trim().is_empty() {
            String::new()
        } else {
            match hub::parse_query(text) {
                Ok(HubQuery::Keyword(k)) => k,
                Ok(HubQuery::Repo(r) | HubQuery::File { repo: r, .. }) => r.id(),
                Err(e) => return hub_bad(e),
            }
        };
        // A collection that fails its pinned digest says so instead of looking like a search without results.
        let entries = match crate::collections::localai() {
            Ok(e) => e,
            Err(e) => return hub_bad(e),
        };
        let rows = crate::collections::search(entries, &words, format, capability);
        Self::filtered(rows, &post)
    }

    fn filtered(rows: Vec<Value>, post: &crate::discover_filters::PostFilter) -> Value {
        let avail = crate::agent_auto::memory().map(|m| m.available);
        let (items, hidden) = crate::discover_filters::apply(rows, post, avail);
        json!({ "ok": true, "items": items, "hidden": hidden })
    }

    /// `hub.licences {}` (NTI-127): the NEXUS licence registry for the Discover licence picker. Works offline.
    pub(super) fn hub_licences(&self) -> Value {
        crate::discover_filters::licences_value()
    }

    /// The "open this repository" answer for a Hugging Face repository or file query.
    fn hf_open(&self, q: HubQuery) -> Value {
        match q {
            HubQuery::File { repo, revision, path } => json!({
                "ok": true, "open": { "source": "huggingface", "repo": repo.id(), "revision": revision, "file": path }, "items": []
            }),
            HubQuery::Repo(r) => json!({
                "ok": true, "open": { "source": "huggingface", "repo": r.id(), "revision": "main", "file": null }, "items": []
            }),
            HubQuery::Keyword(_) => hub_bad("Type a repository name or address."),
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

    /// The `source` field (NTI-118): absent or `huggingface` means Hugging Face. Sources whose search and
    /// download are not built yet are refused here.
    fn source_arg(p: &Value) -> Result<SourceId, Value> {
        match SourceId::parse(field(p, "source").and_then(Value::as_str).unwrap_or("")) {
            // SECURITY: GitHub is not a catalog; only the Studio list of this app names its two pinned files (UIX-25).
            Some(SourceId::GitHub) | None => Err(hub_bad("Unknown model source.")),
            Some(s) => Ok(s),
        }
    }

    fn repo_arg(p: &Value) -> Result<(RepoId, String), Value> {
        let repo = field(p, "repo")
            .and_then(Value::as_str)
            .and_then(RepoId::parse)
            .ok_or_else(|| hub_bad("Unknown repository."))?;
        let default_rev = match Self::source_arg(p) {
            Ok(SourceId::ModelScope) => crate::source_modelscope::DEFAULT_REVISION,
            Ok(SourceId::Ollama) => crate::source_ollama::DEFAULT_TAG,
            _ => "main",
        };
        let rev = field(p, "revision").and_then(Value::as_str).unwrap_or(default_rev);
        let rev = hub::check_revision(rev).ok_or_else(|| hub_bad("Unknown revision."))?;
        Ok((repo, rev))
    }

    /// Fetches a repository's files at `rev` from `source` and builds its variants (NTI-118/119).
    async fn source_variants(&self, source: SourceId, repo: &RepoId, rev: &str) -> Result<Vec<Value>, Value> {
        self.resolver().variants(source, repo, rev).await.map_err(resolve_failure)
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
        let source = match Self::source_arg(p) {
            Ok(s) => s,
            Err(e) => return Ok(e),
        };
        if source == SourceId::DockerHub && !crate::source_docker::in_namespace(&repo) {
            return Ok(hub_bad("NEXUS offers Docker Hub models from the ai/ namespace only."));
        }
        let mut details = match source {
            SourceId::Civitai => match self.civitai_model(&repo).await {
                Ok(m) => match crate::source_civitai::normalize_info(&repo, &m, self.deps.config.get().privacy.allow_mature_models) {
                    Ok((d, _)) => d,
                    Err(e) => return Ok(hub_bad(e)),
                },
                Err(e) => return Ok(e),
            },
            SourceId::Ollama => crate::source_ollama::details(&repo),
            SourceId::DockerHub => match self.source_json(source, crate::source_docker::info_url(&repo), 2 << 20).await {
                Ok(v) => crate::source_docker::normalize_info(&repo, &v).0,
                Err(e) => return Ok(e),
            },
            SourceId::ModelScope => {
                match self.source_json(source, crate::source_modelscope::info_url(&repo), 2 << 20).await {
                    Ok(v) => crate::source_modelscope::normalize_info(&repo, &v).0,
                    Err(e) => return Ok(e),
                }
            }
            _ => match self.hub_json(hub::info_url(&repo), 2 << 20).await {
                Ok(v) => hub::normalize_info(&repo, &v),
                Err(e) => return Ok(e),
            },
        };
        // LTX-E26: a revenue or user limit is shown before the download. First-party registry text, never the card's.
        let notice = details["license"].as_str().and_then(crate::discover_filters::licence).map_or("", |l| &l.notice);
        details["licenceNotice"] = json!(notice);
        if details["gated"] == true {
            return Ok(
                json!({ "ok": true, "repo": details, "variants": [], "note": "This repository is gated: accept its terms on huggingface.co. NEXUS downloads public repositories only." }),
            );
        }
        match self.source_variants(source, &repo, &rev).await {
            Ok(v) => Ok(
                json!({ "ok": true, "source": source.as_str(), "repo": details, "revision": rev, "variants": v, "memory": crate::sysstats::read() }),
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
        if Self::source_arg(p) == Ok(SourceId::Ollama) {
            // The registry has no model card; the page is only opened in the browser, never fetched.
            return Ok(json!({ "ok": true, "text": format!("The model card is on {}.", crate::source_ollama::page_url(&repo)) }));
        }
        if Self::source_arg(p) == Ok(SourceId::Civitai) {
            return Ok(match self.civitai_model(&repo).await {
                Ok(m) => match crate::source_civitai::normalize_info(&repo, &m, self.deps.config.get().privacy.allow_mature_models) {
                    Ok((_, text)) => json!({ "ok": true, "text": text }),
                    Err(e) => hub_bad(e),
                },
                Err(e) => e,
            });
        }
        if Self::source_arg(p) == Ok(SourceId::DockerHub) {
            return match self.source_json(SourceId::DockerHub, crate::source_docker::info_url(&repo), 2 << 20).await {
                Ok(v) => Ok(json!({ "ok": true, "text": hub::card_text(&crate::source_docker::normalize_info(&repo, &v).1) })),
                Err(e) => Ok(e),
            };
        }
        if Self::source_arg(p) == Ok(SourceId::ModelScope) {
            return match self.source_json(SourceId::ModelScope, crate::source_modelscope::info_url(&repo), 2 << 20).await {
                Ok(v) => Ok(json!({ "ok": true, "text": hub::card_text(&crate::source_modelscope::normalize_info(&repo, &v).1) })),
                Err(e) => Ok(e),
            };
        }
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
        let source = match Self::source_arg(p) {
            Ok(s) => s,
            Err(e) => return Ok(e),
        };
        let variants = match self.source_variants(source, &repo, &rev).await {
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
        let files: Vec<(String, u64, Option<String>)> = if source == SourceId::DockerHub {
            // NTI-121: the tag's GGUF layers, addressed by digest.
            match self.resolver().docker_files(&repo, vid).await.map_err(resolve_failure) {
                Ok(f) => f.into_iter().filter(|f| f.path.ends_with(".gguf")).map(|f| (f.path, f.size, Some(f.digest))).collect(),
                Err(e) => return Ok(e),
            }
        } else {
            v["files"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| {
                    Some((f["path"].as_str()?.to_string(), f["size"].as_u64()?, f["remote"].as_str().map(String::from)))
                })
                .filter(|(p, _, _)| p.to_ascii_lowercase().ends_with(".gguf"))
                .collect()
        };
        // SECURITY: a split set reads one header per shard; capped so one click cannot fan out (CWE-400).
        if files.is_empty() || files.len() > 64 {
            return Ok(hub_bad("This variant has no GGUF file NEXUS can read."));
        }
        let transport = self.hub().source();
        let mut parts = Vec::new();
        let mut read = 0u64;
        for (path, size, remote) in &files {
            let Some(url) = crate::model_sources::file_url(source, &repo, &rev, path, remote.as_deref()) else {
                return Ok(hub_bad("A file in this variant has a name NEXUS does not accept."));
            };
            match crate::gguf_head::fetch_facts(transport.as_ref(), url, *size).await {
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
        if let Some(id) = field(p, "studio").and_then(Value::as_str) {
            return self.studio_download(id, field(p, "acceptLicence") == Some(&Value::Bool(true))).await;
        }
        let source = match Self::source_arg(p) {
            Ok(s) => s,
            Err(e) => return Ok(e),
        };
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
            let variants = match self.source_variants(source, &repo, &rev).await {
                Ok(v) => v,
                Err(e) => return Ok(e),
            };
            // SECURITY: the variant is looked up in a fresh Hub answer; the window's own file list is never used.
            let Some(v) = variants.into_iter().find(|v| v["id"] == vid) else {
                return Ok(hub_bad("That variant is not in this repository."));
            };
            let list = match self.resolver().job_files(source, &repo, &v, vid).await {
                Ok(l) => l,
                Err(e) => return Ok(resolve_failure(e)),
            };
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
        // The shelf is pinned to Hugging Face whatever the window sent.
        let source = if pinned { SourceId::HuggingFace } else { source };
        let folder = self.hub().job_dir_for(source, &repo);
        let mut detail = vec![
            format!("{} file(s), about {:.2} GB, from {}.", files.len(), size as f64 / 1e9, source.label()),
            format!("Saved to {}.", folder.display()),
            format!("Each file is checked against the SHA-256 {} lists before it is kept.", source.label()),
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
                "Download {} ({label}) from {}?",
                crate::describe::quote(&repo.id(), 120),
                source.label()
            ),
            detail,
            body: json!({ "source": source.as_str(), "repo": repo.id(), "revision": rev, "label": label, "files": files.iter().map(|f| json!({"path": f.path, "sha256": f.sha256})).collect::<Vec<_>>(), "offlineException": offline }),
            allow_label: Some("Download".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was downloaded."));
        }
        let target = utf16_prefix(&format!("{} {label}", repo.id()), 160);
        match self.hub().add_from(source, repo, rev, label, files) {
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

    /// The folder the runtime of this app reads its models from (crate::hub_studio, UIX-25).
    fn studio_dir(&self) -> PathBuf {
        let data = self.deps.develop_dir.parent().unwrap_or(&self.deps.develop_dir);
        crate::hub_studio::runtime_models_dir(&self.deps.config.get().model_roots, data)
    }

    /// `hub.download {studio, acceptLicence}`: one model that the Studio page needs, into the runtime's folder (UIX-25).
    ///
    /// Security: the window sends an id only; files, hashes, folder and licence come from the pinned list (CWE-20,
    /// CWE-494). A licence with terms needs the person's tick, and the native question follows in every case (AC-3).
    async fn studio_download(&self, id: &str, accepted: bool) -> Result<Value, BridgeError> {
        let list = match crate::hub_studio::studio_models() {
            Ok(l) => l,
            Err(e) => return Ok(hub_bad(e)),
        };
        let Some(m) = list.into_iter().find(|m| m.id == id) else {
            return Ok(hub_bad("Unknown Studio model."));
        };
        if m.terms.is_some() && !accepted {
            return Ok(hub_bad("Read what the licence asks and accept it first."));
        }
        let dir = m.dir(&self.studio_dir());
        let parts = m.missing(&dir);
        if parts.is_empty() {
            return Ok(hub_bad("This model is already there."));
        }
        let target = utf16_prefix(&format!("Studio: {} ({})", m.title, m.id), 160);
        let audit = |decision: &str, detail: String, digest: String| NewAuditEntry {
            action: "hub.download".into(),
            target: target.clone(),
            decision: decision.into(),
            detail: utf16_prefix(&detail, 200),
            digest,
        };
        let offline = match self.offline_state().await {
            OfflineState::Off => false,
            OfflineState::On => true,
            OfflineState::Unreadable => {
                self.audit(audit("declined", "Refused: the runtime's Offline Mode could not be read".into(), NO_DIGEST.into())).await;
                return Ok(json!({ "ok": false, "error": "The runtime did not say whether Offline Mode is on, so nothing was downloaded.", "code": "E_UNAVAILABLE" }));
            }
        };
        let size: u64 = parts.iter().flat_map(|p| &p.files).map(|f| f.size).sum();
        let from: Vec<String> = parts.iter().map(|p| format!("{} ({})", p.repo.id(), p.source.label())).collect();
        let mut detail = vec![
            format!("About {:.2} GB from {}.", size as f64 / 1e9, from.join(" and ")),
            format!("Saved to {}.", dir.display()),
            format!("Licence: {}.{}", m.license, m.terms.as_ref().map(|t| format!(" {t}")).unwrap_or_default()),
            "Files and their SHA-256 are pinned to a reviewed commit and checked before they are kept.".into(),
        ];
        if offline {
            detail.insert(0, "Offline Mode is on. Allowing this download is a one-time exception; Offline Mode stays on.".into());
        }
        let req = crate::describe::ApprovalRequest {
            action: "hub.download".into(),
            target: target.clone(),
            title: format!("Download {} for Studio?", crate::describe::quote(&m.title, 80)),
            detail,
            body: json!({ "studio": m.id, "licence": m.license, "offlineException": offline, "files": parts.iter().flat_map(|p| p.files.iter().map(|f| json!({"repo": p.repo.id(), "revision": p.revision, "path": f.path, "sha256": f.sha256}))).collect::<Vec<_>>() }),
            allow_label: Some("Download".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was downloaded."));
        }
        let mut last = Err("Nothing to download.".to_string());
        for p in parts {
            last = self.hub().add_to(Some(dir.clone()), p.source, p.repo, p.revision, m.title.clone(), p.files);
            if last.is_err() {
                break;
            }
        }
        match last {
            Ok(id) => {
                self.audit(audit("allowed", format!("Queued. Licence {}{}", m.license, if m.terms.is_some() { ", accepted" } else { "" }), answer.digest)).await;
                Ok(json!({ "ok": true, "id": id }))
            }
            Err(e) => {
                self.audit(audit("failed", e.clone(), answer.digest)).await;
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
        // SECURITY (PC finding 2026-12-13): resume and retry download again, so they follow the runtime's Offline
        // Mode exactly like a new download: a native one-time-exception dialog when it is on, refused when it cannot
        // be read (fail closed), and an activity-log entry either way (NIST AC-3, AU-2, SC-7).
        let mut digest = NO_DIGEST.to_string();
        if matches!(action, "resume" | "retry") {
            let Some(job) = self.hub().get(id) else {
                return Ok(hub_bad("Unknown download."));
            };
            let target = utf16_prefix(&format!("{} {}", job.repo.id(), job.label), 160);
            match self.offline_state().await {
                OfflineState::Off => {}
                OfflineState::Unreadable => {
                    self.audit(NewAuditEntry {
                        action: format!("hub.{action}"),
                        target,
                        decision: "declined".into(),
                        detail: "Refused: the runtime's Offline Mode could not be read".into(),
                        digest: NO_DIGEST.into(),
                    })
                    .await;
                    return Ok(
                        json!({ "ok": false, "error": "The runtime did not say whether Offline Mode is on, so nothing was downloaded.", "code": "E_UNAVAILABLE" }),
                    );
                }
                OfflineState::On => {
                    let left = job.total_bytes().saturating_sub(job.done_bytes);
                    let req = crate::describe::ApprovalRequest {
                        action: format!("hub.{action}"),
                        target: target.clone(),
                        title: format!(
                            "{} {} from {} while Offline Mode is on?",
                            if action == "resume" { "Resume downloading" } else { "Download again" },
                            crate::describe::quote(&job.repo.id(), 120),
                            job.source.label()
                        ),
                        detail: vec![
                            "Offline Mode is on. Allowing this download is a one-time exception; Offline Mode stays on."
                                .into(),
                            format!("About {:.2} GB left to download ({}).", left as f64 / 1e9, job.label),
                        ],
                        body: json!({ "id": id, "action": action, "repo": job.repo.id(), "source": job.source.as_str(), "offlineException": true }),
                        allow_label: Some(if action == "resume" { "Resume" } else { "Retry" }.into()),
                    };
                    let answer = self.deps.approvals.request(&req).await?;
                    if answer.decision != Decision::Allowed {
                        return Ok(declined(answer.decision, "Nothing was downloaded."));
                    }
                    digest = answer.digest;
                }
            }
        }
        match self.hub().control(id, action) {
            Ok(()) => {
                if action == "resume" || action == "retry" {
                    let target = self
                        .hub()
                        .get(id)
                        .map(|j| utf16_prefix(&format!("{} {}", j.repo.id(), j.label), 160))
                        .unwrap_or_else(|| utf16_prefix(id, 32));
                    self.audit(NewAuditEntry {
                        action: format!("hub.{action}"),
                        target,
                        decision: "allowed".into(),
                        detail: if digest == NO_DIGEST { "Download continued".into() } else { "Download continued as a one-time Offline Mode exception".into() },
                        digest: digest.clone(),
                    })
                    .await;
                }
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
        let studio_dir = self.studio_dir();
        json!({
            "ok": true,
            // UIX-25: what the Studio page needs, and whether it is there.
            "studio": crate::hub_studio::studio_models().map(|l| l.iter().map(|m| m.to_value(&studio_dir)).collect::<Vec<_>>()).unwrap_or_default(),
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

    pub(super) async fn runtime_post(&self, path: &str, body: Value, timeout_ms: u64) -> Value {
        self.service_post(ServiceId::Runtime, path, body, timeout_ms).await
    }

    /// One loopback call to a service the app knows: `GET` when `body` is null, else `POST` JSON.
    /// Security: `path` is a constant of the caller; the port comes from the app's own service list (CWE-918).
    async fn service_post(&self, id: ServiceId, path: &str, body: Value, timeout_ms: u64) -> Value {
        let svc = self.service(id);
        if !svc.state.is_up() {
            let error = if id == ServiceId::Ollama {
                "Ollama is not running."
            } else {
                "The Runtime is not running. Start it on Home first."
            };
            return json!({ "ok": false, "error": error, "code": "E_UNAVAILABLE" });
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

    /// `models.eject {model, source?}`: Ollama `keep_alive: 0` (unload now), sent to the service that holds the model:
    /// `runtime` (default) or `ollama`.
    ///
    /// Security: the name passes the model-name allow-list and `source` is one of two fixed words that pick a loopback
    /// port the app itself knows; the window never names a port or an address (CWE-20, CWE-918).
    pub(super) async fn models_eject(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(model) = field(p, "model")
            .and_then(Value::as_str)
            .filter(|m| crate::model_prefs::is_model_name(m))
        else {
            return Ok(hub_bad("Unknown model name."));
        };
        let service = match field(p, "source") {
            None | Some(Value::Null) => ServiceId::Runtime,
            Some(v) => match v.as_str() {
                Some("runtime") => ServiceId::Runtime,
                Some("ollama") => ServiceId::Ollama,
                _ => return Ok(hub_bad("source must be runtime or ollama.")),
            },
        };
        let r = self
            .service_post(
                service,
                "/api/generate",
                json!({ "model": model, "keep_alive": 0 }),
                CALL_TIMEOUT_MS,
            )
            .await;
        // An image, music or speech engine that is working cannot be taken away; the runtime says so and the person
        // must not read that as "ejected".
        if r["data"]["nexus_unloaded"] == json!(false) && r["data"]["nexus_in_use"] == json!(true) {
            return Ok(json!({ "ok": false, "error": "It is working right now. Try again when it has finished.", "code": "E_BUSY" }));
        }
        Ok(r)
    }

    /// `models.loaded`: everything in memory now, from the runtime's and Ollama's `/api/ps` (see
    /// [`crate::loaded_models`]). Fails only when neither service answers.
    pub(super) async fn models_loaded(&self) -> Result<Value, BridgeError> {
        use crate::loaded_models::{merge, Answer};
        let ask = |id: ServiceId| async move {
            if !self.service(id).state.is_up() {
                return Answer::Off;
            }
            let mut r = self.service_post(id, "/api/ps", Value::Null, CALL_TIMEOUT_MS).await;
            if r["ok"] == json!(true) {
                Answer::Ok(r["data"].take())
            } else {
                Answer::Failed(r["error"].as_str().unwrap_or("no answer").to_string())
            }
        };
        let (runtime, ollama) = tokio::join!(ask(ServiceId::Runtime), ask(ServiceId::Ollama));
        Ok(match merge(&runtime, &ollama) {
            Some(data) => json!({ "ok": true, "data": data }),
            None => {
                let error = match (&runtime, &ollama) {
                    (Answer::Failed(e), _) | (_, Answer::Failed(e)) => e.clone(),
                    _ => "The Runtime is not running. Start it on Home first.".to_string(),
                };
                json!({ "ok": false, "error": error, "code": "E_UNAVAILABLE" })
            }
        })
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


impl Bridge {
    /// `models.import {mode?, publisher?, model?}` (plan NTI-128, the counterpart of LM Studio's `lms import`):
    /// the native "Browse files" dialog, a check of every chosen file (crate::model_import::plan), one native
    /// confirmation naming each file, its destination and the mode, then the import and an activity-log entry.
    /// Returns `{ok, cancelled?, imported: [{name, dest, repo, format, size, sha256}], skipped: [{name, reason}]}`.
    /// Security: the window names only the mode and optional names; the files come from the OS dialog and are
    /// checked here (CWE-20, CWE-59, CWE-434); nothing is written before the person allows it (NIST AC-3, AU-2).
    pub(super) async fn models_import(&self, p: &Value) -> Result<Value, BridgeError> {
        use crate::model_import::{self as mi, Mode};
        let Some(mode) = Mode::parse(field(p, "mode").and_then(Value::as_str)) else {
            return Ok(hub_bad("mode must be \"copy\", \"link\" or \"move\"."));
        };
        // SECURITY: optional names are length-capped here and pattern-checked by model_import (CWE-20).
        let name_arg = |k: &str| -> Result<Option<String>, Value> {
            match field(p, k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if s.len() <= 96 => Ok(Some(s.clone())),
                _ => Err(hub_bad(format!("{k} must be a short name."))),
            }
        };
        let (publisher, model) = match (name_arg("publisher"), name_arg("model")) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => return Ok(e),
        };
        let Some(chosen) = self.deps.approvals.dialog().pick_paths(false).await else {
            return Ok(json!({ "ok": true, "cancelled": true, "imported": [], "skipped": [] }));
        };
        // SECURITY: a bounded number of files per import (CWE-400).
        if chosen.len() > mi::MAX_FILES {
            return Ok(hub_bad(format!("Choose at most {} files at a time.", mi::MAX_FILES)));
        }
        let root = self.deps.config.get().model_library(&self.deps.home);
        let (plans, mut skipped) = blocking(move || {
            let mut plans: Vec<mi::Planned> = vec![];
            let mut skipped = vec![];
            for src in &chosen {
                let name = src.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                match mi::plan(src, &root, publisher.as_deref(), model.as_deref()) {
                    // Two chosen files with the same name would collide in one folder: keep the first.
                    Ok(pl) if plans.iter().any(|x| x.dest == pl.dest) => {
                        skipped.push(json!({ "name": name, "reason": "Another chosen file has the same name." }))
                    }
                    Ok(pl) => plans.push(pl),
                    Err(e) => skipped.push(json!({ "name": name, "reason": e })),
                }
            }
            Ok((plans, skipped))
        })
        .await?;
        if plans.is_empty() {
            return Ok(json!({ "ok": true, "imported": [], "skipped": skipped }));
        }
        let mut detail = vec![format!("How: {}", mode.describe())];
        for pl in &plans {
            detail.push(format!(
                "{} ({}, {}) -> {}",
                crate::describe::quote(&pl.src.to_string_lossy(), 200),
                pl.format,
                human_bytes(pl.size),
                crate::describe::quote(&pl.dest.to_string_lossy(), 200),
            ));
        }
        let req = ApprovalRequest {
            action: "models.import".into(),
            target: plans.iter().map(|x| x.repo.as_str()).collect::<Vec<_>>().join(", "),
            title: format!("Import {} model file{} into NEXUS?", plans.len(), if plans.len() == 1 { "" } else { "s" }),
            detail,
            body: json!({
                "mode": format!("{mode:?}").to_lowercase(),
                "files": plans.iter().map(|x| json!({
                    "src": x.src.to_string_lossy(), "dest": x.dest.to_string_lossy(), "size": x.size,
                })).collect::<Vec<_>>(),
            }),
            allow_label: Some("Import".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was imported."));
        }
        let (imported, failed) = blocking(move || {
            let mut imported = vec![];
            let mut failed = vec![];
            for pl in &plans {
                let name = pl.dest.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                match mi::execute(pl, mode) {
                    Ok(sha) => imported.push(json!({
                        "name": name, "dest": pl.dest.to_string_lossy(), "repo": pl.repo,
                        "format": pl.format, "size": pl.size, "sha256": sha,
                    })),
                    Err(e) => failed.push(json!({ "name": name, "reason": e })),
                }
            }
            Ok((imported, failed))
        })
        .await?;
        skipped.extend(failed);
        self.audit(crate::audit_log::entry(
            "models.import",
            &utf16_prefix(&req.target, 200),
            "allowed",
            &format!("{} imported ({}), {} skipped", imported.len(), mode.describe(), skipped.len()),
        ))
        .await;
        Ok(json!({ "ok": true, "imported": imported, "skipped": skipped }))
    }
}

fn human_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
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
