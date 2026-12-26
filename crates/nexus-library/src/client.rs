//! File: crates/nexus-library/src/client.rs
//!
//! Purpose: the open library's network side (KNOW-15, KNOW-16, KNOW-17). [`Library`] searches a source,
//! previews an item, and downloads picked files into the [`Store`], always through the polite fetcher:
//!
//! 1. the link must be HTTPS on the source's listed hosts (or the person's own Gutenberg mirror);
//! 2. pacing: the source's `min_interval_ms` between calls and at most `per_minute` calls in any 60 s window
//!    (the source's published numbers, or NEXUS's conservative default);
//! 3. robots.txt: file downloads honour robots.txt and its Crawl-delay for our agent. Calls to a source's
//!    documented API endpoints (search, metadata, file API) follow that API's published terms instead, which is
//!    what those terms are for; several API hosts disallow all crawling in robots.txt while inviting programs
//!    through the API (export.arxiv.org, zenodo.org/api);
//! 4. byte caps (`max_file_bytes`, at most 32 MiB per file in this version) and the published checksum is
//!    verified when the source gives SHA-256, SHA-1 or MD5;
//! 5. the licence gate ([`crate::licence::decide`]) must allow `download` before any file is fetched.
//!
//! Security: CWE-918 (host allow-list + nexus-sitelearn's public-address pinning), CWE-400 (caps, pacing),
//! CWE-345 (checksum verification), CWE-22 (content-addressed store), NIST SP 800-53 AU-2 (every download
//! and refusal is written to the ledger). No cookies, no credentials, a generic user agent
//! (`NEXUS-SiteLearn`), no personal details sent.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;

use nexus_sitelearn::fetch::{fetch, Purpose};
use nexus_sitelearn::net::{Resolver, SystemResolver};
use nexus_sitelearn::robots::Robots;
use nexus_sitelearn::SiteLearnConfig;

use crate::connectors::{gutenberg, Connector};
use crate::licence::{decide, UsePolicy, Uses};
use crate::store::{ItemRecord, Store, StoredFile};
use crate::terms::{SourceTerms, TermsRegistry};
use crate::text::https_on_hosts;
use crate::{Item, LibraryError, Result};

/// Settings of a [`Library`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryConfig {
    /// Library folder.
    pub root: std::path::PathBuf,
    /// Largest file downloaded, bytes (1 KiB ..= 32 MiB).
    #[serde(default = "default_max_file")]
    pub max_file_bytes: u64,
    /// Request timeout, seconds (5 ..= 120).
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Use the system HTTPS proxy (cloud sandboxes).
    #[serde(default)]
    pub use_system_proxy: bool,
    /// Extra root CA file (PEM) for a proxy that re-signs TLS.
    #[serde(default)]
    pub extra_root_ca_file: Option<String>,
    /// Project Gutenberg mirror link template with `{id}` and `{file}` (none by default).
    #[serde(default)]
    pub gutenberg_mirror: Option<String>,
    /// Use policy switches.
    #[serde(default)]
    pub policy: UsePolicy,
    /// INSECURE — DEV ONLY: exact host names allowed to resolve to private addresses (tests).
    #[serde(default)]
    pub insecure_allow_private_hosts: Vec<String>,
}

fn default_max_file() -> u64 {
    32 * 1024 * 1024
}
fn default_timeout() -> u64 {
    60
}

impl LibraryConfig {
    /// Defaults for a library folder.
    pub fn new(root: impl Into<std::path::PathBuf>) -> Self {
        Self {
            root: root.into(),
            max_file_bytes: default_max_file(),
            timeout_secs: default_timeout(),
            use_system_proxy: false,
            extra_root_ca_file: None,
            gutenberg_mirror: None,
            policy: UsePolicy {
                personal_or_research: true,
                ..Default::default()
            },
            insecure_allow_private_hosts: Vec::new(),
        }
    }

    fn sitelearn(&self) -> Result<SiteLearnConfig> {
        if !(1024..=32 * 1024 * 1024).contains(&self.max_file_bytes)
            || !(5..=120).contains(&self.timeout_secs)
        {
            return Err(LibraryError("bad_config"));
        }
        if let Some(m) = &self.gutenberg_mirror {
            if !gutenberg::mirror_ok(m) {
                return Err(LibraryError("bad_mirror"));
            }
        }
        let cfg = SiteLearnConfig {
            enabled: true,
            max_page_bytes: 8 * 1024 * 1024,
            max_document_bytes: self.max_file_bytes,
            timeout_secs: self.timeout_secs,
            https_only: true,
            use_system_proxy: self.use_system_proxy,
            extra_root_ca_file: self.extra_root_ca_file.clone(),
            insecure_allow_private_hosts: self.insecure_allow_private_hosts.clone(),
            ..SiteLearnConfig::default()
        };
        cfg.validate().map_err(|_| LibraryError("bad_config"))?;
        Ok(cfg)
    }
}

/// Per-source pacing state.
#[derive(Default)]
struct Pace {
    last: Option<Instant>,
    window: VecDeque<Instant>,
}

/// One search result with what it allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultRow {
    pub item: Item,
    pub uses: Uses,
}

/// A search answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchOutcome {
    pub source: String,
    pub terms_url: String,
    pub rate_note: String,
    pub results: Vec<ResultRow>,
}

/// The open library.
pub struct Library {
    pub terms: TermsRegistry,
    pub store: Store,
    pub config: LibraryConfig,
    cfg: SiteLearnConfig,
    resolver: Arc<dyn Resolver>,
    pace: Mutex<BTreeMap<String, Pace>>,
    robots: Mutex<BTreeMap<String, Robots>>,
    gutenberg_books: Mutex<Option<Vec<gutenberg::Book>>>,
}

impl Library {
    /// Opens a library with the bundled terms and the system resolver.
    ///
    /// # Errors
    /// `bad_config`, `bad_mirror`, `store_io`, terms errors.
    pub fn open(config: LibraryConfig) -> Result<Self> {
        Self::with(config, TermsRegistry::bundled()?, Arc::new(SystemResolver))
    }

    /// Opens a library with given terms and resolver (tests).
    ///
    /// # Errors
    /// As [`Self::open`].
    pub fn with(
        config: LibraryConfig,
        terms: TermsRegistry,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self> {
        let cfg = config.sitelearn()?;
        Ok(Self {
            terms,
            store: Store::open(&config.root)?,
            config,
            cfg,
            resolver,
            pace: Mutex::new(BTreeMap::new()),
            robots: Mutex::new(BTreeMap::new()),
            gutenberg_books: Mutex::new(None),
        })
    }

    fn source(&self, id: &str) -> Result<&SourceTerms> {
        self.terms.source(id).ok_or(LibraryError("unknown_source"))
    }

    /// The hosts a source may be reached on (plus the person's Gutenberg mirror host).
    fn hosts_for(&self, t: &SourceTerms) -> Vec<String> {
        let mut h = t.hosts.clone();
        if t.id == "project-gutenberg" {
            if let Some(m) = &self.config.gutenberg_mirror {
                if let Ok(u) = Url::parse(&m.replace("{id}", "1").replace("{file}", "f")) {
                    if let Some(host) = u.host_str() {
                        h.push(host.to_ascii_lowercase());
                    }
                }
            }
        }
        h
    }

    /// Waits until source `t` may be called again (pacing), then records the call.
    async fn wait_turn(&self, t: &SourceTerms, extra_delay_ms: u64) {
        let gap = Duration::from_millis(t.rate.min_interval_ms.max(extra_delay_ms));
        loop {
            let wait = {
                let mut p = self.pace.lock().await;
                let st = p.entry(t.id.clone()).or_default();
                let now = Instant::now();
                while st
                    .window
                    .front()
                    .is_some_and(|f| now.duration_since(*f) >= Duration::from_secs(60))
                {
                    st.window.pop_front();
                }
                let by_gap = st
                    .last
                    .map(|l| gap.saturating_sub(now.duration_since(l)))
                    .unwrap_or_default();
                let by_window = if st.window.len() as u32 >= t.rate.per_minute {
                    st.window
                        .front()
                        .map(|f| Duration::from_secs(60).saturating_sub(now.duration_since(*f)))
                        .unwrap_or_default()
                } else {
                    Duration::ZERO
                };
                let w = by_gap.max(by_window);
                if w.is_zero() {
                    st.last = Some(now);
                    st.window.push_back(now);
                    return;
                }
                w
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// robots.txt for `u`'s host (fetched once per run; 404/410 = no rules; any other failure = refuse all).
    async fn robots_for(&self, u: &Url) -> Robots {
        let key = format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""));
        if let Some(r) = self.robots.lock().await.get(&key) {
            return r.clone();
        }
        let robots_url = match Url::parse(&format!("{key}/robots.txt")) {
            Ok(x) => x,
            Err(_) => return Robots::disallow_all(),
        };
        let host = u.host_str().unwrap_or("").to_string();
        let same_host = move |x: &Url| x.host_str() == Some(host.as_str());
        let r = match fetch(
            &self.cfg,
            self.resolver.as_ref(),
            &robots_url,
            Purpose::Robots,
            &same_host,
            None,
            None,
        )
        .await
        {
            Ok(f) => Robots::parse(&f.body, nexus_sitelearn::config::USER_AGENT_TOKEN),
            Err(e) if matches!(e.status, Some(404) | Some(410)) => Robots::allow_all(),
            Err(_) => Robots::disallow_all(),
        };
        self.robots.lock().await.insert(key, r.clone());
        r
    }

    /// Fetches `link` for source `t`.
    async fn get(
        &self,
        t: &SourceTerms,
        link: &str,
        purpose: Purpose,
        honour_robots: bool,
    ) -> Result<nexus_sitelearn::fetch::Fetched> {
        let hosts = self.hosts_for(t);
        if !https_on_hosts(link, &hosts) {
            return Err(LibraryError("host_not_allowed"));
        }
        let u = Url::parse(link).map_err(|_| LibraryError("bad_url"))?;
        let mut delay = 0;
        if honour_robots {
            let r = self.robots_for(&u).await;
            let pq = match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            };
            if !r.allowed(&pq) {
                return Err(LibraryError("robots_disallow"));
            }
            delay = r.crawl_delay_ms.unwrap_or(0).min(120_000);
        }
        self.wait_turn(t, delay).await;
        let in_scope = move |x: &Url| https_on_hosts(x.as_str(), &hosts);
        fetch(
            &self.cfg,
            self.resolver.as_ref(),
            &u,
            purpose,
            &in_scope,
            None,
            None,
        )
        .await
        .map_err(|e| match e.status {
            Some(429) => LibraryError("rate_limited"),
            Some(401) | Some(403) => LibraryError("access_denied"),
            Some(404) | Some(410) => LibraryError("not_found"),
            _ => match e.code.0 {
                "too_large" => LibraryError("too_large"),
                "bad_content_type" => LibraryError("bad_content_type"),
                "redirect_out_of_scope" => LibraryError("redirect_not_allowed"),
                "timeout" => LibraryError("timeout"),
                _ => LibraryError("fetch_failed"),
            },
        })
    }

    /// Searches source `source` for `query`.
    ///
    /// # Errors
    /// `unknown_source`, `no_connector`, `empty_query`, fetch codes, `bad_answer`.
    pub async fn search(
        &self,
        source: &str,
        query: &str,
        page: u32,
        per_page: u32,
        language: Option<&str>,
    ) -> Result<SearchOutcome> {
        let t = self.source(source)?.clone();
        let q: String = query
            .chars()
            .filter(|c| !c.is_control())
            .take(300)
            .collect();
        if q.trim().is_empty() {
            return Err(LibraryError("empty_query"));
        }
        let conn = Connector::from_id(&t.connector).ok_or(LibraryError("no_connector"))?;
        if t.access == "key-needed" {
            return Err(LibraryError("key_needed"));
        }
        let per_page = per_page.clamp(1, t.max_page_size.unwrap_or(100).min(100));
        let items = if conn == Connector::Gutenberg {
            let books = self.gutenberg_catalog(&t).await?;
            gutenberg::search(
                &books,
                &q,
                language,
                page,
                per_page,
                self.config.gutenberg_mirror.as_deref(),
            )
        } else {
            let link = conn
                .search_url(&t.search_endpoint, &q, page, per_page)
                .ok_or(LibraryError("no_connector"))?;
            let body = self.get(&t, &link, Purpose::Api, false).await?.body;
            let mut items = conn.parse_search(&body)?;
            if conn == Connector::HuggingFace {
                // The Hub returns the first page*per_page; keep the requested page.
                let skip = ((page.max(1) - 1) * per_page) as usize;
                items = items.into_iter().skip(skip).collect();
            }
            items
        };
        let results = items
            .into_iter()
            .map(|item| {
                let uses = decide(&item, &t, &self.config.policy);
                ResultRow { item, uses }
            })
            .collect();
        let _ = self
            .store
            .log(&serde_json::json!({"action": "search", "source": source, "results_page": page}));
        Ok(SearchOutcome {
            source: t.id.clone(),
            terms_url: t.terms_url.clone(),
            rate_note: format!(
                "At most one call each {} s and {} a minute ({}).",
                t.rate.min_interval_ms as f64 / 1000.0,
                t.rate.per_minute,
                if t.rate_source == "published" {
                    "the source's published limit"
                } else {
                    "NEXUS default; the source publishes no limit"
                }
            ),
            results,
        })
    }

    /// The Gutenberg catalogue: cached file if younger than 7 days, else downloaded once.
    async fn gutenberg_catalog(&self, t: &SourceTerms) -> Result<Vec<gutenberg::Book>> {
        if let Some(b) = self.gutenberg_books.lock().await.as_ref() {
            return Ok(b.clone());
        }
        let path = self.store.catalog_path("pg_catalog.csv.gz")?;
        let fresh = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(7 * 86_400));
        let gz = if fresh {
            std::fs::read(&path).map_err(|_| LibraryError("store_io"))?
        } else {
            // Official export: robots.txt only disallows /ebooks/search, honoured anyway.
            let f = self.get(t, &t.search_endpoint, Purpose::Data, true).await?;
            self.store.put_catalog("pg_catalog.csv.gz", &f.raw)?;
            let _ = self.store.log(
                &serde_json::json!({"action": "catalog", "source": t.id, "bytes": f.raw.len()}),
            );
            f.raw
        };
        let books = gutenberg::parse_catalog(&gutenberg::gunzip_capped(&gz)?)?;
        *self.gutenberg_books.lock().await = Some(books.clone());
        Ok(books)
    }

    /// Fetches the source's own record of item `id` (with its file list) and decides its uses.
    ///
    /// Security: downloads, learning and automatic runs start from this answer, so a caller cannot claim a better
    /// licence or slip in a file link of its own (CWE-345, CWE-918); the id is checked against the source's grammar
    /// first ([`Connector::lookup_url`]).
    ///
    /// # Errors
    /// `unknown_source`, `no_connector`, `key_needed`, `bad_id`, `not_found`, fetch codes, `bad_answer`.
    pub async fn lookup(&self, source: &str, id: &str) -> Result<ResultRow> {
        let t = self.source(source)?.clone();
        let conn = Connector::from_id(&t.connector).ok_or(LibraryError("no_connector"))?;
        if t.access == "key-needed" {
            return Err(LibraryError("key_needed"));
        }
        let item = if conn == Connector::Gutenberg {
            let n: u32 = id.parse().map_err(|_| LibraryError("bad_id"))?;
            let books = self.gutenberg_catalog(&t).await?;
            let b = books
                .iter()
                .find(|b| b.id == n)
                .ok_or(LibraryError("not_found"))?;
            gutenberg::to_item(b, self.config.gutenberg_mirror.as_deref())
        } else {
            let link = conn
                .lookup_url(&t.search_endpoint, id)
                .ok_or(LibraryError("bad_id"))?;
            let body = self.get(&t, &link, Purpose::Api, false).await?.body;
            let items = conn.parse_search(&body)?;
            // arXiv answers with the newest version (`2210.15016v2`) when asked for `2210.15016`.
            let same = |x: &Item| {
                x.id == id
                    || (conn == Connector::Arxiv
                        && x.id.strip_prefix(id).is_some_and(|v| {
                            v.len() > 1
                                && v.starts_with('v')
                                && v[1..].bytes().all(|b| b.is_ascii_digit())
                        }))
            };
            items
                .into_iter()
                .find(same)
                .ok_or(LibraryError("not_found"))?
        };
        self.preview(item).await
    }

    /// Decides `rec`'s uses again under the current terms and [`crate::licence::UsePolicy`], so a switch the person
    /// turned on after the download (non-commercial use, share-alike duties) counts, and a stricter one too.
    ///
    /// # Errors
    /// `unknown_source`.
    pub fn refresh_uses(&self, rec: &mut ItemRecord) -> Result<()> {
        let t = self.source(&rec.item.source)?;
        rec.uses = decide(&rec.item, t, &self.config.policy);
        Ok(())
    }

    /// Fills an item's file list when the search answer did not carry it.
    ///
    /// # Errors
    /// fetch codes, `bad_answer`.
    pub async fn preview(&self, mut item: Item) -> Result<ResultRow> {
        let t = self.source(&item.source)?.clone();
        if let Some(conn) = Connector::from_id(&t.connector) {
            if let Some(link) = conn.preview_url(&item) {
                let body = self.get(&t, &link, Purpose::Api, false).await?.body;
                conn.apply_preview(&mut item, &body)?;
            }
        }
        let uses = decide(&item, &t, &self.config.policy);
        Ok(ResultRow { item, uses })
    }

    /// Downloads the files of `item` named in `file_names` (all listed files when empty) into the library.
    ///
    /// # Errors
    /// `licence_forbids_download` (with the item logged as refused), `no_files`, fetch codes,
    /// `checksum_mismatch`, `store_io`.
    pub async fn download(
        &self,
        item: &Item,
        file_names: &[String],
        picked_by: &str,
    ) -> Result<ItemRecord> {
        let t = self.source(&item.source)?.clone();
        let uses = decide(item, &t, &self.config.policy);
        if !uses.download {
            let _ = self.store.log(&serde_json::json!({
                "action": "refused", "source": item.source, "id": item.id, "licence": uses.licence.id, "reasons": uses.reasons
            }));
            return Err(LibraryError("licence_forbids_download"));
        }
        let files: Vec<_> = item
            .files
            .iter()
            .filter(|f| file_names.is_empty() || file_names.iter().any(|n| n == &f.name))
            .cloned()
            .collect();
        if files.is_empty() {
            return Err(LibraryError("no_files"));
        }
        let mut rec = match self.store.load(&item.source, &item.id) {
            Ok(r) => r,
            Err(_) => ItemRecord {
                item: item.clone(),
                uses: uses.clone(),
                terms_url: t.terms_url.clone(),
                terms_checked: t.checked.clone(),
                added_at: crate::now_secs(),
                picked_by: picked_by.to_string(),
                files: Vec::new(),
                taught: Vec::new(),
                skipped: Vec::new(),
            },
        };
        rec.uses = uses;
        // "Download all" (no names given) skips a file the source refuses and keeps the rest, so one blocked
        // rendering (for example Europe PMC's HTML page answering 403 to programs) does not cost the article's
        // XML. Named files stay strict. SECURITY: rate limits, timeouts and checksum mismatches are never
        // skipped: they stop the download (CWE-770 politeness, CWE-345 integrity).
        let all = file_names.is_empty();
        rec.skipped.clear();
        for f in files {
            if rec.files.iter().any(|s| s.name == f.name) {
                continue;
            }
            if f.size.is_some_and(|s| s > self.config.max_file_bytes) {
                if all {
                    self.skip(&mut rec, &f.name, "too_large");
                    continue;
                }
                return Err(LibraryError("too_large"));
            }
            // File downloads honour robots.txt; Zenodo's file API path is itself allowed there.
            let got = match self.get(&t, &f.url, Purpose::Data, true).await {
                Ok(g) => g,
                Err(e) if all && skippable(e.0) => {
                    self.skip(&mut rec, &f.name, e.0);
                    continue;
                }
                Err(e) => return Err(e),
            };
            let verified = match f.checksum.as_deref() {
                Some(c) => {
                    if !checksum_matches(c, &got.raw) {
                        let _ = self.store.log(&serde_json::json!({"action": "checksum_mismatch", "source": item.source, "id": item.id, "file": f.name}));
                        return Err(LibraryError("checksum_mismatch"));
                    }
                    true
                }
                None => false,
            };
            let (path, sha) = self.store.put_file(&got.raw, &f.format)?;
            rec.files.push(StoredFile {
                name: f.name.clone(),
                url: got.final_url.to_string(),
                format: f.format.clone(),
                bytes: got.raw.len() as u64,
                sha256: sha.clone(),
                source_checksum: f.checksum.clone(),
                checksum_verified: verified,
                path,
                fetched_at: crate::now_secs(),
            });
            let _ = self.store.log(&serde_json::json!({
                "action": "download", "source": item.source, "id": item.id, "file": f.name, "sha256": sha,
                "bytes": got.raw.len(), "licence": rec.uses.licence.id, "picked_by": picked_by
            }));
        }
        if rec.files.is_empty() {
            // Nothing could be fetched (and nothing was stored before): say why with the first file's reason
            // rather than keep an empty record.
            return Err(LibraryError(
                rec.skipped
                    .first()
                    .map_or("no_files", |s| skip_code(&s.reason)),
            ));
        }
        self.store.save(&rec)?;
        Ok(rec)
    }

    /// Notes a skipped file on the record and in the ledger (NIST AU-2).
    fn skip(&self, rec: &mut ItemRecord, name: &str, reason: &'static str) {
        rec.skipped.push(crate::store::SkippedFile {
            name: name.to_string(),
            reason: reason.to_string(),
        });
        let _ = self.store.log(&serde_json::json!({
            "action": "skipped", "source": rec.item.source, "id": rec.item.id, "file": name, "reason": reason
        }));
    }
}

/// Fetch codes a "download all" may skip file by file. Rate limits and timeouts are left out on purpose.
fn skippable(code: &str) -> bool {
    matches!(
        code,
        "robots_disallow"
            | "access_denied"
            | "not_found"
            | "too_large"
            | "bad_content_type"
            | "redirect_not_allowed"
            | "host_not_allowed"
    )
}

/// Maps a stored skip reason back to its static error code.
fn skip_code(reason: &str) -> &'static str {
    [
        "robots_disallow",
        "access_denied",
        "not_found",
        "too_large",
        "bad_content_type",
        "redirect_not_allowed",
        "host_not_allowed",
    ]
    .into_iter()
    .find(|c| *c == reason)
    .unwrap_or("fetch_failed")
}

/// `true` when `bytes` match a published `algo:hex` checksum (sha256, sha1, md5). Unknown algorithms fail.
pub fn checksum_matches(c: &str, bytes: &[u8]) -> bool {
    let Some((algo, want)) = c.split_once(':') else {
        return false;
    };
    let want = want.to_ascii_lowercase();
    let got = match algo {
        "sha256" => hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes)),
        "sha1" => hex::encode(<sha1::Sha1 as sha1::Digest>::digest(bytes)),
        "md5" => hex::encode(<md5::Md5 as md5::Digest>::digest(bytes)),
        _ => return false,
    };
    got == want
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Download all" may skip refused files, but never past a rate limit, a timeout or a bad checksum.
    #[test]
    fn download_all_skips_only_refusals() {
        for c in [
            "robots_disallow",
            "access_denied",
            "not_found",
            "too_large",
            "bad_content_type",
        ] {
            assert!(skippable(c), "{c}");
            assert_eq!(skip_code(c), c);
        }
        for c in [
            "rate_limited",
            "timeout",
            "checksum_mismatch",
            "fetch_failed",
            "store_io",
        ] {
            assert!(!skippable(c), "{c}");
        }
        assert_eq!(skip_code("something else"), "fetch_failed");
    }

    #[test]
    fn checksums() {
        assert!(checksum_matches(
            "md5:5d41402abc4b2a76b9719d911017c592",
            b"hello"
        ));
        assert!(checksum_matches(
            "sha1:aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
            b"hello"
        ));
        assert!(checksum_matches(
            "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            b"hello"
        ));
        assert!(!checksum_matches("md5:00", b"hello"));
        assert!(!checksum_matches("crc32:1234", b"hello"));
    }

    #[test]
    fn config_bounds() {
        let mut c = LibraryConfig::new(crate::store::tests::scratch("cfg"));
        assert!(c.sitelearn().is_ok());
        c.max_file_bytes = 10;
        assert_eq!(c.sitelearn().unwrap_err().0, "bad_config");
        let mut c = LibraryConfig::new(crate::store::tests::scratch("cfg"));
        c.gutenberg_mirror = Some("http://x/{id}/{file}".into());
        assert_eq!(c.sitelearn().unwrap_err().0, "bad_mirror");
    }

    #[tokio::test]
    async fn refuses_hosts_and_unknown_licences_offline() {
        let root = crate::store::tests::scratch("client");
        let lib = Library::open(LibraryConfig::new(&root)).unwrap();
        let t = lib.source("zenodo").unwrap().clone();
        assert_eq!(
            lib.get(&t, "https://evil.example/x", Purpose::Api, false)
                .await
                .unwrap_err()
                .0,
            "host_not_allowed"
        );
        let mut item = crate::store::tests::sample_item();
        item.licence_raw = String::new();
        assert_eq!(
            lib.download(&item, &[], "hand-picked").await.unwrap_err().0,
            "licence_forbids_download"
        );
        item.licence_raw = "cc-by-4.0".into();
        assert_eq!(
            lib.download(&item, &[], "hand-picked").await.unwrap_err().0,
            "no_files"
        );
        assert_eq!(
            lib.search("nope", "x", 1, 5, None).await.unwrap_err().0,
            "unknown_source"
        );
        assert_eq!(
            lib.search("zenodo", "  ", 1, 5, None).await.unwrap_err().0,
            "empty_query"
        );
        assert_eq!(
            lib.search("openalex", "x", 1, 5, None).await.unwrap_err().0,
            "no_connector"
        );
        let ledger = std::fs::read_to_string(root.join("ledger.jsonl")).unwrap();
        assert!(ledger.contains("\"refused\""));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pacing_waits_between_calls() {
        let root = crate::store::tests::scratch("pace");
        let lib = Library::open(LibraryConfig::new(&root)).unwrap();
        let mut t = lib.source("zenodo").unwrap().clone();
        t.rate.min_interval_ms = 1000;
        let start = Instant::now();
        lib.wait_turn(&t, 0).await;
        lib.wait_turn(&t, 0).await;
        assert!(start.elapsed() >= Duration::from_millis(950));
        let _ = std::fs::remove_dir_all(&root);
    }
}
