// =============================================================================
// File: crates/nexus-runtime/src/hub_lookup.rs
// Purpose: Optional Hub lookup with consent, allow-list and cache (`UNX-DET-10`,
//          `UNX-D7`). No network request is ever made without an explicit,
//          per-repo consent action; only allow-listed hosts and owners are
//          queried; every answer is cached so repeated views never re-hit the
//          network. The transport is pluggable and fail-closed: with none
//          configured the lookup says so instead of guessing.
// Security controls:
//   - UNX-D7 / UNX-SEC-13: consent gate first, Offline Mode refuses outright.
//   - Page 08 §"Hub lookups": the lookup tells the hub which model the user
//     has, only on request; the privacy note says so on every report.
//   - CWE-22: repo ids are charset-validated with exactly one `/` and no
//     traversal; cache keys are content hashes, never repo-derived paths.
//   - CWE-400: response bodies are bounded; the cache holds bounded entries.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `nexus_detect`.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// One outbound transport attempt, injected so the lookup itself can be
/// exercised without a network (`UNX-DET-10`). The production default
/// (`NoTransport`) is fail-closed: it refuses and names what is missing.
pub trait HubFetcher: Send + Sync {
    /// Performs the HTTP GET for `url` and returns the raw body.
    fn fetch(&self, url: &str) -> std::result::Result<Vec<u8>, String>;
}

/// The default transport: none. The lookup is honest about it.
pub struct NoTransport;

impl HubFetcher for NoTransport {
    fn fetch(&self, _url: &str) -> std::result::Result<Vec<u8>, String> {
        Err("no outbound transport configured; install one or run offline".to_string())
    }
}

/// Environment variable that turns the live transport on. Only the exact
/// value `https` does; anything else (or nothing) keeps [`NoTransport`].
pub const HUB_TRANSPORT_ENV: &str = "NEXUS_HUB_TRANSPORT";

/// Hosts the live transport may ever contact, whatever the allow-list file
/// says. A lookup URL for any other host is refused before a connection is
/// opened (SSRF, CWE-918).
pub const LIVE_TRANSPORT_HOSTS: &[&str] = &["huggingface.co"];

/// Upper bound for one live request, connect and body together (CWE-400).
pub const LIVE_TRANSPORT_TIMEOUT_SECS: u64 = 15;

/// The opt-in live transport (`UNX-DET-10`): one HTTPS GET to a host on
/// [`LIVE_TRANSPORT_HOSTS`], made only after [`run_lookup`]'s consent,
/// Offline Mode and allow-list gates have passed.
///
/// Security:
/// - TLS through `reqwest` with `rustls` and its built-in roots; certificate
///   checks are never turned off (NIST SC-8, SC-13).
/// - `https://` only, fixed host list, no redirects, so an answer cannot send
///   the runtime somewhere else (CWE-918, CWE-601).
/// - A fixed timeout and a streaming body cap (CWE-400).
/// - The request carries no cookies, no tokens and a generic user agent: the
///   only thing the hub learns is the repository id the user asked about,
///   which the privacy note on every report says (CWE-359).
///
/// `fetch` blocks; call it from a blocking thread (the route runs the lookup
/// in `spawn_blocking`). Outside a Tokio runtime it refuses by name.
pub struct HttpsTransport {
    client: reqwest::Client,
    max_body_bytes: usize,
}

impl HttpsTransport {
    /// Builds the transport with a body cap of `max_body_bytes`.
    ///
    /// # Errors
    /// When the TLS client cannot be built.
    pub fn new(max_body_bytes: usize) -> std::result::Result<Self, String> {
        let client = nexus_tls::http_client_builder()
            // SECURITY: never follow a redirect off the allow-listed host.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(LIVE_TRANSPORT_TIMEOUT_SECS))
            .https_only(true)
            .user_agent("nexus-runtime-hub-lookup")
            .build()
            .map_err(|_| "the HTTPS client could not be built".to_string())?;
        Ok(Self {
            client,
            max_body_bytes,
        })
    }

    /// Checks that `url` is `https://<allowed host>/api/models/...` and
    /// nothing else: no user info, no port, no other host.
    pub fn check_url(url: &str) -> std::result::Result<(), String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| "the live transport only speaks https".to_string())?;
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        // SECURITY: `host` must match exactly, so `huggingface.co@evil`,
        // `huggingface.co:8080` and `evil.huggingface.co.example` all fail.
        if !LIVE_TRANSPORT_HOSTS.contains(&host) {
            return Err(
                "the lookup host is not on the live transport's fixed host list".to_string(),
            );
        }
        if !path.starts_with("api/models/")
            || path.contains("..")
            || path.contains('?')
            || path.contains('#')
        {
            return Err("the lookup path is not a model information path".to_string());
        }
        Ok(())
    }

    async fn get(&self, url: &str) -> std::result::Result<Vec<u8>, String> {
        let mut resp = self
            .client
            .get(url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| {
                // Fixed messages only: no OS or proxy detail reaches the report (CWE-209).
                if e.is_timeout() {
                    "the hub did not answer in time".to_string()
                } else {
                    "the hub could not be reached".to_string()
                }
            })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("the hub answered with HTTP {}", status.as_u16()));
        }
        if resp
            .content_length()
            .is_some_and(|n| n > self.max_body_bytes as u64)
        {
            return Err("the hub answer exceeds the body limit".to_string());
        }
        let mut body = Vec::new();
        // SECURITY: stop reading as soon as the cap is passed (CWE-400).
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| "the hub answer was cut off".to_string())?
        {
            if body.len() + chunk.len() > self.max_body_bytes {
                return Err("the hub answer exceeds the body limit".to_string());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

impl HubFetcher for HttpsTransport {
    fn fetch(&self, url: &str) -> std::result::Result<Vec<u8>, String> {
        Self::check_url(url)?;
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| "the live transport needs the runtime's async executor".to_string())?;
        handle.block_on(self.get(url))
    }
}

/// The transport the runtime starts with: [`HttpsTransport`] only when
/// [`HUB_TRANSPORT_ENV`] is exactly `https`, else [`NoTransport`]. Either
/// way no request is ever made without the per-request consent of
/// [`run_lookup`] (`UNX-D7`: network use on request only).
pub fn transport_from_env() -> std::sync::Arc<dyn HubFetcher> {
    match std::env::var(HUB_TRANSPORT_ENV).as_deref() {
        Ok("https") => match HttpsTransport::new(HubLookupConfig::default().max_body_bytes) {
            Ok(t) => std::sync::Arc::new(t),
            // Fail closed: a transport that cannot be built is no transport.
            Err(_) => std::sync::Arc::new(NoTransport),
        },
        _ => std::sync::Arc::new(NoTransport),
    }
}

/// Allow-list and cache configuration (`UNX-DET-10`).
#[derive(Debug, Clone)]
pub struct HubLookupConfig {
    /// Hosts a lookup may be sent to. Default: `huggingface.co` only.
    pub allowed_hosts: Vec<String>,
    /// Repository owners (the part before `/`) a lookup may target.
    /// Empty means nobody is allow-listed yet: lookups are refused until
    /// the user records at least one owner.
    pub allowed_owners: Vec<String>,
    /// Cache directory (under `models_dir` in production).
    pub cache_dir: PathBuf,
    /// Freshness window for cached answers, in seconds.
    pub cache_ttl_secs: u64,
    /// Maximum response body size (`CWE-400`).
    pub max_body_bytes: usize,
}

impl Default for HubLookupConfig {
    fn default() -> Self {
        Self {
            allowed_hosts: vec!["huggingface.co".to_string()],
            allowed_owners: Vec::new(),
            cache_dir: PathBuf::from(".nexus-hub-cache"),
            cache_ttl_secs: 7 * 24 * 3600,
            max_body_bytes: 1024 * 1024,
        }
    }
}

impl HubLookupConfig {
    #[allow(clippy::field_reassign_with_default)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Loads the owner allow-list from `models_dir/.nexus-hub-allowlist.json`
    /// (`{"owners": ["owner-a", ...]}`). A missing file means nobody is
    /// allow-listed; a malformed file is refused, never ignored.
    pub fn load_allowlist(models_dir: &Path) -> std::result::Result<Self, String> {
        let path = models_dir.join(".nexus-hub-allowlist.json");
        let mut cfg = Self::default();
        cfg.cache_dir = models_dir.join(".nexus-hub-cache");
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let v: serde_json::Value = serde_json::from_str(&raw)
                    .map_err(|_| "allowlist file is not valid JSON".to_string())?;
                let owners = v
                    .get("owners")
                    .and_then(|o| o.as_array())
                    .ok_or_else(|| "allowlist file needs an `owners` array".to_string())?;
                for o in owners {
                    let s = o
                        .as_str()
                        .ok_or_else(|| "allowlist owners must be strings".to_string())?;
                    if !valid_owner(s) {
                        return Err(format!("allowlist owner '{s}' is not a valid owner name"));
                    }
                    cfg.allowed_owners.push(s.to_string());
                }
                cfg.allowed_owners.sort();
                Ok(cfg)
            }
            Err(_) => Ok(cfg),
        }
    }
}

/// The explicit consent action (`UNX-D7`): the caller must name the exact
/// repository it wants looked up. A blanket `consent: true` is refused.
#[derive(Debug, Clone, Deserialize)]
pub struct HubConsent {
    /// True only when the user explicitly asked for this lookup.
    pub granted: bool,
    /// The exact repository id the user consented to (must match `repo_id`).
    pub repo: String,
}

/// The minimal, honest summary parsed from a Hub model-info answer.
/// Missing fields stay `None` - they are never invented.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubModelSummary {
    /// The hub's own id for the repository.
    pub hub_id: String,
    /// Hub `pipeline_tag` when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pipeline_tag: Option<String>,
    /// Hub download count when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downloads: Option<u64>,
    /// Hub like count when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub likes: Option<i64>,
    /// Hub `lastModified` when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// Number of listed files (`siblings`) when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<usize>,
    /// The repository's tags, each with what NEXUS does with it (`UNX-TAX-08`). Declared by the uploader, never
    /// verified. Empty in a cache entry written before this field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<nexus_detect::hub_tags::DeclaredHubTag>,
    /// True when the uploader says that the repository runs its own code. NEXUS then treats it as class S2.
    #[serde(default)]
    pub runs_own_code: bool,
}

/// One lookup answer (`UNX-DET-10`).
#[derive(Debug, Clone, Serialize)]
pub struct HubLookupReport {
    /// The repository that was looked up.
    pub repo_id: String,
    /// The revision requested (default: the hub's `main`).
    pub revision: String,
    /// `consent-refused` | `offline-refused` | `not-allow-listed` |
    /// `invalid-repo` | `hit` | `miss` | `stale` | `transport-refused`.
    pub outcome: String,
    /// When the cached body was fetched (present for `hit`/`stale`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fetched_at_utc: Option<String>,
    /// The exact URL the lookup would use or used.
    pub url: String,
    /// The parsed summary (present for `hit`/`miss`/`stale`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<HubModelSummary>,
    /// Fixed privacy note: what the lookup reveals, on every report.
    pub privacy_note: String,
    /// Plain-language detail, refusal reasons included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Charset gate for repository owners.
fn valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 64
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        && !owner.starts_with('.')
}

/// Validates a Hub repository id (`owner/name`): exactly one `/`, safe
/// charset, no traversal anywhere (`CWE-22`).
pub fn validate_repo_id(repo_id: &str) -> std::result::Result<(String, String), String> {
    if repo_id.len() > 160 {
        return Err("repository id is too long".to_string());
    }
    let parts: Vec<&str> = repo_id.split('/').collect();
    if parts.len() != 2 || parts.iter().any(|p| p.is_empty()) {
        return Err("repository id must be exactly 'owner/name'".to_string());
    }
    for p in &parts {
        if p.contains("..") {
            return Err("repository id contains path traversal".to_string());
        }
        if p.bytes().any(|b| {
            !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~')
        }) {
            return Err("repository id has characters outside the Hub charset".to_string());
        }
    }
    let (owner, name) = (parts[0], parts[1]);
    if !valid_owner(owner) {
        return Err(format!("owner '{owner}' is not a valid owner name"));
    }
    if name.starts_with('.') || name.len() > 96 {
        return Err("repository name is invalid".to_string());
    }
    Ok((owner.to_string(), name.to_string()))
}

fn utc_now() -> String {
    nexus_detect::record::utc_timestamp(std::time::SystemTime::now())
}

fn cache_key(repo_id: &str, revision: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"hub-lookup:");
    h.update(repo_id.as_bytes());
    h.update(b"@");
    h.update(revision.as_bytes());
    hex::encode(h.finalize())
}

#[derive(Serialize, Deserialize)]
struct CacheEntry {
    key: String,
    repo_id: String,
    revision: String,
    fetched_at_utc: String,
    fetched_at_epoch_secs: u64,
    summary: HubModelSummary,
}

fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_cache(cache_dir: &Path, entry: &CacheEntry) -> std::result::Result<(), String> {
    std::fs::create_dir_all(cache_dir)
        .map_err(|_| "cache directory is not writable".to_string())?;
    let dst = cache_dir.join(format!("{}.json", entry.key));
    let tmp = cache_dir.join(format!(".{}.tmp.{}", entry.key, std::process::id()));
    let raw =
        serde_json::to_vec(entry).map_err(|_| "cache entry is not serializable".to_string())?;
    {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| "cache write refused (entry exists or cache locked)")?;
        std::io::Write::write_all(&mut out, &raw).map_err(|_| "cache write failed".to_string())?;
    }
    std::fs::rename(&tmp, &dst).map_err(|_| "cache rename failed".to_string())
}

fn read_cache(cache_dir: &Path, key: &str) -> Option<CacheEntry> {
    let raw = std::fs::read(cache_dir.join(format!("{key}.json"))).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn refused(
    outcome: &str,
    repo_id: &str,
    revision: &str,
    url: String,
    detail: String,
) -> HubLookupReport {
    HubLookupReport {
        repo_id: repo_id.to_string(),
        revision: revision.to_string(),
        outcome: outcome.to_string(),
        fetched_at_utc: None,
        url,
        summary: None,
        privacy_note: PRIVACY_NOTE.to_string(),
        detail: Some(detail),
    }
}

/// Fixed on every report (`UNX-DET-10`, page 08): a lookup tells the hub
/// which model the user has, so it only ever runs on an explicit request.
pub const PRIVACY_NOTE: &str =
    "This lookup sends the repository id to the allow-listed hub host; it runs only because you asked for this exact repository.";

/// Runs one Hub lookup (`UNX-DET-10`): consent gate, allow-list, cache,
/// bounded fetch. Every refusal is a named outcome - nothing is guessed and
/// no request is made without the explicit action.
pub fn run_lookup(
    config: &HubLookupConfig,
    offline_mode: bool,
    fetcher: &dyn HubFetcher,
    repo_id: &str,
    revision: Option<&str>,
    consent: &HubConsent,
) -> std::result::Result<HubLookupReport, String> {
    let revision = revision.unwrap_or("main").to_string();
    if revision.len() > 96
        || revision.bytes().any(|b| {
            !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' || b == b'/')
        })
    {
        return Err("revision is not a valid ref name".to_string());
    }
    let url = format!(
        "https://{}/api/models/{}/revision/{}",
        config.allowed_hosts[0], repo_id, revision
    );

    // 1. Offline Mode (`DR-28`): no hub traffic at all.
    if offline_mode {
        return Ok(refused(
            "offline-refused",
            repo_id,
            &revision,
            url,
            "Offline Mode is on; a Hub lookup cannot run until it is turned off".to_string(),
        ));
    }
    // 2. Consent (`UNX-D7`): an explicit action naming this exact repo.
    if !consent.granted || consent.repo != repo_id {
        return Ok(refused(
            "consent-refused",
            repo_id,
            &revision,
            url,
            "no request without an explicit action: consent must name this exact repository"
                .to_string(),
        ));
    }
    // 3. Repo id shape (`CWE-22`).
    let (owner, _name) = validate_repo_id(repo_id)?;
    // 4. Allow-list: host fixed to the configured first host; owner recorded.
    if config.allowed_owners.is_empty() || !config.allowed_owners.iter().any(|o| o == &owner) {
        return Ok(refused(
            "not-allow-listed",
            repo_id,
            &revision,
            url,
            format!(
                "owner '{owner}' is not on the allow-list; add it to .nexus-hub-allowlist.json first"
            ),
        ));
    }

    // 5. Cache: a fresh answer never touches the network.
    let key = cache_key(repo_id, &revision);
    if let Some(entry) = read_cache(&config.cache_dir, &key) {
        if entry.repo_id == repo_id && entry.revision == revision {
            let age = epoch_secs().saturating_sub(entry.fetched_at_epoch_secs);
            if age < config.cache_ttl_secs {
                return Ok(HubLookupReport {
                    repo_id: repo_id.to_string(),
                    revision: revision.clone(),
                    outcome: "hit".to_string(),
                    fetched_at_utc: Some(entry.fetched_at_utc.clone()),
                    url: url.clone(),
                    summary: Some(entry.summary),
                    privacy_note: PRIVACY_NOTE.to_string(),
                    detail: Some("served from cache; no network request was made".to_string()),
                });
            }
        }
    }

    // 6. Fetch (bounded, `CWE-400`).
    match fetcher.fetch(&url) {
        Ok(body) => {
            if body.len() > config.max_body_bytes {
                return Err(format!(
                    "hub answer of {} bytes exceeds the {} byte limit",
                    body.len(),
                    config.max_body_bytes
                ));
            }
            let v: serde_json::Value = serde_json::from_slice(&body)
                .map_err(|_| "hub answer is not valid JSON".to_string())?;
            let tags = nexus_detect::hub_tags::read_hub_answer(&v, |id| {
                nexus_detect::record::Vocabulary::builtin()
                    .lists()
                    .tasks
                    .iter()
                    .any(|t| t == id)
            });
            let summary = HubModelSummary {
                runs_own_code: tags
                    .iter()
                    .any(|t| t.decision.action == nexus_detect::hub_tags::TagAction::SafetyClassS2),
                tags,
                hub_id: v
                    .get("id")
                    .and_then(|x| x.as_str())
                    .unwrap_or(repo_id)
                    .to_string(),
                pipeline_tag: v
                    .get("pipeline_tag")
                    .and_then(|x| x.as_str())
                    .map(String::from),
                downloads: v.get("downloads").and_then(|x| x.as_u64()),
                likes: v.get("likes").and_then(|x| x.as_i64()),
                last_modified: v
                    .get("lastModified")
                    .and_then(|x| x.as_str())
                    .map(String::from),
                files: v
                    .get("siblings")
                    .and_then(|x| x.as_array())
                    .map(|a| a.len()),
            };
            let entry = CacheEntry {
                key: key.clone(),
                repo_id: repo_id.to_string(),
                revision: revision.clone(),
                fetched_at_utc: utc_now(),
                fetched_at_epoch_secs: epoch_secs(),
                summary: summary.clone(),
            };
            let cache_write = write_cache(&config.cache_dir, &entry);
            Ok(HubLookupReport {
                repo_id: repo_id.to_string(),
                revision: revision.clone(),
                outcome: "miss".to_string(),
                fetched_at_utc: Some(entry.fetched_at_utc.clone()),
                url,
                summary: Some(summary),
                privacy_note: PRIVACY_NOTE.to_string(),
                detail: Some(match cache_write {
                    Ok(()) => "fetched once and cached; later views reuse the cache".to_string(),
                    Err(e) => format!("fetched, but the cache write was refused: {e}"),
                }),
            })
        }
        Err(_) => {
            // A stale entry may still be served, clearly marked.
            if let Some(entry) = read_cache(&config.cache_dir, &key) {
                if entry.repo_id == repo_id && entry.revision == revision {
                    return Ok(HubLookupReport {
                        repo_id: repo_id.to_string(),
                        revision: revision.clone(),
                        outcome: "stale".to_string(),
                        fetched_at_utc: Some(entry.fetched_at_utc),
                        url,
                        summary: Some(entry.summary),
                        privacy_note: PRIVACY_NOTE.to_string(),
                        detail: Some(
                            "fetch failed; serving the stale cached answer, clearly marked"
                                .to_string(),
                        ),
                    });
                }
            }
            Ok(refused(
                "transport-refused",
                repo_id,
                &revision,
                url,
                "the transport refused the fetch; nothing was sent or stored".to_string(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingFetcher {
        body: Vec<u8>,
        calls: AtomicUsize,
    }

    impl HubFetcher for CountingFetcher {
        fn fetch(&self, _url: &str) -> std::result::Result<Vec<u8>, String> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.body.clone())
        }
    }

    struct FailingFetcher;

    impl HubFetcher for FailingFetcher {
        fn fetch(&self, _url: &str) -> std::result::Result<Vec<u8>, String> {
            Err("network unreachable".to_string())
        }
    }

    fn hub_body() -> Vec<u8> {
        serde_json::json!({
            "id": "owner-a/model-x",
            "pipeline_tag": "text-generation",
            "downloads": 1234,
            "likes": 56,
            "lastModified": "2026-01-02T03:04:05Z",
            "siblings": [{"rfilename": "config.json"}, {"rfilename": "model.safetensors"}]
        })
        .to_string()
        .into_bytes()
    }

    fn consented(repo: &str) -> HubConsent {
        HubConsent {
            granted: true,
            repo: repo.to_string(),
        }
    }

    fn config(tmp: &Path) -> HubLookupConfig {
        HubLookupConfig {
            allowed_owners: vec!["owner-a".to_string()],
            cache_dir: tmp.join("cache"),
            ..Default::default()
        }
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hub_lookup_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn lookup_requires_consent_allowlist_and_caches() {
        let tmp = tmp_dir("main");
        let cfg = config(&tmp);
        let fetcher = CountingFetcher {
            body: hub_body(),
            calls: AtomicUsize::new(0),
        };

        // Consent refused before anything else.
        let r = run_lookup(
            &cfg,
            false,
            &fetcher,
            "owner-a/model-x",
            None,
            &HubConsent {
                granted: false,
                repo: "owner-a/model-x".to_string(),
            },
        )
        .unwrap();
        assert_eq!(r.outcome, "consent-refused");
        assert_eq!(fetcher.calls.load(Ordering::Relaxed), 0);
        let r = run_lookup(
            &cfg,
            false,
            &fetcher,
            "owner-a/model-x",
            None,
            &HubConsent {
                granted: true,
                repo: "owner-b/model-x".to_string(),
            },
        )
        .unwrap();
        assert_eq!(r.outcome, "consent-refused");

        // Allow-list: an unlisted owner is refused without a request.
        let cfg_none = HubLookupConfig {
            cache_dir: tmp.join("cache"),
            ..Default::default()
        };
        let r = run_lookup(
            &cfg_none,
            false,
            &fetcher,
            "owner-a/model-x",
            None,
            &consented("owner-a/model-x"),
        )
        .unwrap();
        assert_eq!(r.outcome, "not-allow-listed");
        assert_eq!(fetcher.calls.load(Ordering::Relaxed), 0);

        // Invalid repo ids are refused outright.
        for bad in [
            "owner-a",
            "owner-a/../x",
            "owner a/model",
            "owner-a/",
            "/model-x",
            ".hidden/x",
            "owner-a/",
        ] {
            assert!(validate_repo_id(bad).is_err(), "{bad} must be refused");
        }
        assert!(validate_repo_id("owner-a/model-x").is_ok());

        // Offline Mode refuses even with consent and allow-list.
        let r = run_lookup(
            &cfg,
            true,
            &fetcher,
            "owner-a/model-x",
            None,
            &consented("owner-a/model-x"),
        )
        .unwrap();
        assert_eq!(r.outcome, "offline-refused");
        assert_eq!(fetcher.calls.load(Ordering::Relaxed), 0);

        // A real lookup: one fetch, cached.
        let r = run_lookup(
            &cfg,
            false,
            &fetcher,
            "owner-a/model-x",
            None,
            &consented("owner-a/model-x"),
        )
        .unwrap();
        assert_eq!(r.outcome, "miss");
        assert_eq!(fetcher.calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            r.summary.as_ref().unwrap().pipeline_tag.as_deref(),
            Some("text-generation")
        );
        assert_eq!(r.summary.as_ref().unwrap().files, Some(2));
        assert!(r
            .url
            .starts_with("https://huggingface.co/api/models/owner-a/model-x"));

        // The second view is a cache hit: no further fetch.
        let r = run_lookup(
            &cfg,
            false,
            &fetcher,
            "owner-a/model-x",
            None,
            &consented("owner-a/model-x"),
        )
        .unwrap();
        assert_eq!(r.outcome, "hit");
        assert_eq!(fetcher.calls.load(Ordering::Relaxed), 1);
        assert!(r.fetched_at_utc.is_some());

        // A failing transport serves the stale entry when expired, clearly marked.
        let mut stale_cfg = cfg.clone();
        stale_cfg.cache_ttl_secs = 0;
        let r = run_lookup(
            &stale_cfg,
            false,
            &FailingFetcher,
            "owner-a/model-x",
            None,
            &consented("owner-a/model-x"),
        )
        .unwrap();
        assert_eq!(r.outcome, "stale");
        assert!(r.summary.is_some());

        // With no cache at all, a failing transport is an honest refusal.
        let empty = HubLookupConfig {
            allowed_owners: vec!["owner-a".to_string()],
            cache_dir: tmp.join("nope"),
            ..Default::default()
        };
        let r = run_lookup(
            &empty,
            false,
            &FailingFetcher,
            "owner-a/model-x",
            None,
            &consented("owner-a/model-x"),
        )
        .unwrap();
        assert_eq!(r.outcome, "transport-refused");
    }

    #[test]
    fn allowlist_file_loads_or_refuses_cleanly() {
        let tmp = tmp_dir("allow");
        // Missing file: nobody allow-listed.
        let cfg = HubLookupConfig::load_allowlist(&tmp).unwrap();
        assert!(cfg.allowed_owners.is_empty());
        // Valid file.
        std::fs::write(
            tmp.join(".nexus-hub-allowlist.json"),
            r#"{"owners":["owner-a","owner_b"]}"#,
        )
        .unwrap();
        let cfg = HubLookupConfig::load_allowlist(&tmp).unwrap();
        assert_eq!(cfg.allowed_owners, vec!["owner-a", "owner_b"]);
        // Malformed file is refused, never ignored.
        std::fs::write(tmp.join(".nexus-hub-allowlist.json"), "not json").unwrap();
        assert!(HubLookupConfig::load_allowlist(&tmp).is_err());
        std::fs::write(
            tmp.join(".nexus-hub-allowlist.json"),
            r#"{"owners":["../evil"]}"#,
        )
        .unwrap();
        assert!(HubLookupConfig::load_allowlist(&tmp).is_err());
    }

    #[test]
    fn live_transport_refuses_every_url_but_the_model_api_on_the_fixed_host() {
        assert!(HttpsTransport::check_url(
            "https://huggingface.co/api/models/org/name/revision/main"
        )
        .is_ok());
        for bad in [
            "http://huggingface.co/api/models/org/name",
            "https://huggingface.co:8443/api/models/org/name",
            "https://user@huggingface.co/api/models/org/name",
            "https://huggingface.co.example/api/models/org/name",
            "https://evil.example/api/models/org/name",
            "https://huggingface.co/org/name/resolve/main/model.safetensors",
            "https://huggingface.co/api/models/../../etc",
            "https://huggingface.co/api/models/org/name?x=1",
            "ftp://huggingface.co/api/models/org/name",
        ] {
            assert!(HttpsTransport::check_url(bad).is_err(), "{bad}");
        }
        // The URL check runs before anything else, so no request is made.
        let t = HttpsTransport::new(1024).unwrap();
        assert!(t.fetch("http://127.0.0.1:1/api/models/a/b").is_err());
        // Outside an async runtime the transport refuses by name.
        let e = t
            .fetch("https://huggingface.co/api/models/a/b")
            .unwrap_err();
        assert!(e.contains("async executor"), "{e}");
    }

    #[test]
    fn only_the_exact_env_value_turns_the_live_transport_on() {
        // Not set in the test environment: the fail-closed default. (The env
        // var is read once at start-up; this test does not set it, so it
        // cannot race other tests.)
        if std::env::var_os(HUB_TRANSPORT_ENV).is_none() {
            let t = transport_from_env();
            let e = t
                .fetch("https://huggingface.co/api/models/a/b")
                .unwrap_err();
            assert!(e.contains("no outbound transport configured"), "{e}");
        }
    }

    /// Live check against the real hub. Ignored by default (it needs the
    /// network); run with `cargo test -p nexus-runtime --lib live_hub -- --ignored`.
    #[test]
    #[ignore = "needs network access to huggingface.co"]
    fn live_hub_lookup_end_to_end() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let tmp = tmp_dir("live");
        std::fs::write(
            tmp.join(".nexus-hub-allowlist.json"),
            r#"{"owners":["openai-community"]}"#,
        )
        .unwrap();
        let cfg = HubLookupConfig::load_allowlist(&tmp).unwrap();
        let repo = "openai-community/gpt2";
        let consent = HubConsent {
            granted: true,
            repo: repo.to_string(),
        };
        let report = rt
            .block_on(async {
                tokio::task::spawn_blocking(move || {
                    let t = HttpsTransport::new(cfg.max_body_bytes).unwrap();
                    run_lookup(&cfg, false, &t, repo, None, &consent)
                })
                .await
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            report.outcome, "miss",
            "a first lookup is a cache miss that fetched: {report:?}"
        );
        let summary = report.summary.unwrap();
        assert_eq!(summary.hub_id, repo);
        assert_eq!(summary.pipeline_tag.as_deref(), Some("text-generation"));
    }

    #[test]
    fn default_transport_is_fail_closed() {
        let e = NoTransport
            .fetch("https://huggingface.co/api/models/x")
            .unwrap_err();
        assert!(e.contains("no outbound transport configured"), "{e}");
    }

    /// W2 real run (`UNX-DET-10`): the opt-in HTTPS transport against the real Hub.
    /// Runs only when `NEXUS_LIVE_HUB=1` (the real-run driver sets it) so a plain
    /// `cargo test` never touches the network (`UNX-D7`).
    #[test]
    fn live_hub_lookup_cache_consent_and_allowlist_paths() {
        if std::env::var_os("NEXUS_LIVE_HUB").is_none() {
            eprintln!("SKIPPED: set NEXUS_LIVE_HUB=1 for the live lookup");
            return;
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = std::env::temp_dir().join(format!("nexus_live_hub_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = HubLookupConfig {
            allowed_owners: vec!["HuggingFaceTB".to_string()],
            cache_dir: dir.clone(),
            ..HubLookupConfig::default()
        };
        let repo = "HuggingFaceTB/SmolLM2-135M-Instruct";
        let consent = HubConsent {
            granted: true,
            repo: repo.to_string(),
        };
        let t = HttpsTransport::new(cfg.max_body_bytes).unwrap();
        let (cfg2, c2) = (cfg.clone(), consent.clone());
        let first = rt
            .block_on(async move {
                tokio::task::spawn_blocking(move || run_lookup(&cfg2, false, &t, repo, None, &c2))
                    .await
                    .unwrap()
            })
            .expect("live lookup");
        assert_eq!(first.outcome, "miss", "{first:?}");
        let sum = first.summary.as_ref().expect("summary");
        assert_eq!(sum.pipeline_tag.as_deref(), Some("text-generation"));
        assert!(sum.files.unwrap_or(0) > 0);
        // Second call is served from the cache with a failing transport: no network.
        let second = run_lookup(&cfg, false, &FailingFetcher, repo, None, &consent).unwrap();
        assert_eq!(second.outcome, "hit");
        // Refusals make no request.
        let no_consent = HubConsent {
            granted: false,
            repo: repo.to_string(),
        };
        assert_eq!(
            run_lookup(&cfg, false, &FailingFetcher, repo, None, &no_consent)
                .unwrap()
                .outcome,
            "consent-refused"
        );
        assert_eq!(
            run_lookup(&cfg, true, &FailingFetcher, repo, None, &consent)
                .unwrap()
                .outcome,
            "offline-refused"
        );
        let other = HubConsent {
            granted: true,
            repo: "evil/x".into(),
        };
        assert_eq!(
            run_lookup(&cfg, false, &FailingFetcher, "evil/x", None, &other)
                .unwrap()
                .outcome,
            "not-allow-listed"
        );
        // A repository that does not exist is a typed refusal, never a panic.
        let ghost_cfg = HubLookupConfig {
            allowed_owners: vec!["HuggingFaceTB".into()],
            cache_dir: dir.clone(),
            ..HubLookupConfig::default()
        };
        let ghost = "HuggingFaceTB/this-repository-does-not-exist-w2";
        let gc = HubConsent {
            granted: true,
            repo: ghost.into(),
        };
        let t2 = HttpsTransport::new(ghost_cfg.max_body_bytes).unwrap();
        let r = rt.block_on(async move {
            tokio::task::spawn_blocking(move || {
                run_lookup(&ghost_cfg, false, &t2, ghost, None, &gc)
            })
            .await
            .unwrap()
        });
        let msg = format!("{r:?}");
        assert!(
            msg.contains("404") || msg.contains("transport-refused"),
            "{msg}"
        );
        // The URL must be fixed: a redirect off-host or a hostile host is refused.
        assert!(
            HttpsTransport::check_url("https://huggingface.co@evil.example/api/models/a/b")
                .is_err()
        );
        assert!(HttpsTransport::check_url("https://huggingface.co:8080/api/models/a/b").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
