//! File: crates/nexus-sitelearn/src/learner.rs
//!
//! Security references in this file: CWE-918, CWE-400, CWE-770, CWE-312, CWE-522, OWASP LLM01, NIST AU-3, CWE-20 (cited in the comments below).
//!
//! Purpose: the site-learning engine.
//! - [`SiteLearner::request`]: "learn this site". Checks the link (SSRF guard), the requester's
//!   daily quota, and the per-site window: a site learned less than `refresh_days` ago is NOT
//!   crawled again (answer `already_learned` with the next allowed time); a site being crawled
//!   answers `in_progress`; a site past its window starts a refresh. A request inside a site that
//!   is already covered (same host, under its prefix) is the same site.
//! - [`SiteLearner::tick`]: one slice of background work: start due refreshes, then fetch at most
//!   `pages_per_tick` pages, never faster than each host's delay (max of the configured gap and
//!   robots.txt Crawl-delay, plus back-off), never past the global hourly page/byte budget.
//!   Large sites are therefore learned slowly over hours or days instead of all at once.
//! - [`SiteLearner::run`]: the background updater loop (one tick every `tick_secs`).
//! - [`SiteLearner::forget_site`]: removes a site, and optionally every passage it taught.
//!
//! Each learned page goes into the site's catdb database through `research_remember` (one current
//! copy per link, category `web/<host>/<scope>/<section>`), and its provenance (link, final link,
//! time, status, validators, content hash, passage id, redactions, requester, generation) into the
//! ledger.
//!
//! Inputs: a [`LearnRequest`] from the owner's desktop/CLI/agent (management token on the runtime
//! routes); everything fetched is untrusted data.
//! Outputs: [`RequestOutcome`], [`TickReport`], ledger rows, catdb passages.
//!
//! Security controls:
//! - CWE-918: `scope::check_url` + `net::resolve_checked` at request time and inside `fetch` on
//!   every hop; links found in pages must stay in the site's scope.
//! - CWE-400 / CWE-770: per-site page and depth caps, frontier cap (4x pages), per-host delay,
//!   global hourly page/byte budget, per-user daily request quota, max sites, retries capped at 3.
//! - Politeness: robots.txt (cached 24 h; unreachable = disallow all, retried after 1 h),
//!   Crawl-delay, `noindex` / `nofollow` (meta and X-Robots-Tag), 429/503 Retry-After back-off.
//! - CWE-312 / CWE-522: `scrub` removes credential-looking strings before storing.
//! - CWE-522 / CWE-598 / CWE-532: a link that lets its holder in (token, key, session, signature) is not opened, not
//!   learned and not written down: the queue, the audit row and the page's final address hold it without its
//!   parameters (`scope::without_secret`), marked `link_secret`, and the crawl goes on with the other pages. This holds
//!   for links found on a page, in a sitemap or in a request. A site's own redirect to such an address is followed.
//! - CWE-835: a page that the store can never take is skipped as `not_storable`; other store errors count as a try.
//! - CWE-639 / CWE-672: passages are forgotten by number and link, never by a noted number alone.
//! - OWASP LLM01: page text is stored as reference data; catdb's context block labels it so and
//!   keeps it out of the instruction channel. Nothing a page says changes what this engine does.
//! - NIST AU-3: provenance and request audit rows.
//!
//! Dependencies: nexus-catdb, url, tokio, serde.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_catdb::research::normalize_url;
use nexus_catdb::{parse_category, validate_db_name, CatDb};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::{ceiling, SiteLearnConfig, USER_AGENT_TOKEN};
use crate::extract::extract;
use crate::fetch::{fetch, Purpose};
use crate::ledger::{HostRow, Ledger, NewSite, PageRow, SiteRow};
use crate::net::{resolve_checked, Resolver, SystemResolver};
use crate::robots::Robots;
use crate::scope::{
    check_url, default_category, host_string, link_is_secret, slug, without_secret, SiteScope,
};
use crate::scrub::scrub;
use crate::{now_ms, SiteLearnError, DAY_MS};

/// Robots.txt is re-read after this long.
const ROBOTS_TTL_MS: i64 = DAY_MS;
/// An unreachable robots.txt is retried after this long (everything disallowed meanwhile).
const ROBOTS_RETRY_MS: i64 = 3_600_000;
/// Fetch attempts per link.
const MAX_ATTEMPTS: i64 = 3;
/// Longest host back-off.
const MAX_BACKOFF_MS: i64 = 6 * 3_600_000;
/// Ledger file name inside the catdb folder.
pub const LEDGER_FILE: &str = "sitelearn.ledger";

/// A "learn this site" request.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LearnRequest {
    /// The link (any page of the site; its folder becomes the scope).
    pub url: String,
    /// Who asked (`[A-Za-z0-9_.@-]{1,64}`), kept as provenance and for the daily quota.
    pub requested_by: String,
    /// Target catdb database name (`[a-z0-9_-]{1,48}`).
    pub catdb: String,
    /// Category path; default `web/<host>/<scope>`.
    #[serde(default)]
    pub category: Option<String>,
    /// Learn the whole host instead of only the seed's folder (default false).
    #[serde(default)]
    pub whole_host: bool,
    /// Lower page cap for this site (cannot exceed the config).
    #[serde(default)]
    pub max_pages: Option<u32>,
    /// Lower depth cap for this site (cannot exceed the config).
    #[serde(default)]
    pub max_depth: Option<u32>,
    /// Refresh window for this site in days (1..=365); default from the config/category.
    #[serde(default)]
    pub refresh_days: Option<u32>,
    /// Background refresh for this site (default: config `auto_refresh`).
    #[serde(default)]
    pub auto_refresh: Option<bool>,
    /// NTI-11: also render each HTML page with JavaScript (for sites that build their pages with scripts). Needs
    /// config `render_javascript` on (else `render_disabled`) and a renderer installed (else `render_unavailable`).
    /// Kept per site; a later request for an already learned site does not change it.
    #[serde(default)]
    pub render_javascript: bool,
}

/// Answer to a learn request.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RequestOutcome {
    /// New site queued; the background updater learns it over time.
    Accepted {
        site_id: i64,
        scope: String,
        catdb: String,
        category: String,
        refresh_days: u32,
        max_pages: u32,
        /// Rough time to learn `max_pages` at the configured pace, minutes.
        estimated_minutes: u64,
    },
    /// Learned less than `refresh_days` ago: nothing is fetched now.
    AlreadyLearned {
        site_id: i64,
        scope: String,
        catdb: String,
        category: String,
        pages_learned: i64,
        last_completed_at: i64,
        /// Earliest time a new request (or the background updater) refreshes it, ms.
        next_allowed_at: i64,
    },
    /// Already being learned (this request is merged into it).
    InProgress {
        site_id: i64,
        scope: String,
        pages_learned: i64,
        queued: i64,
    },
    /// Window over: a refresh generation started (unchanged pages cost one conditional request).
    RefreshStarted {
        site_id: i64,
        scope: String,
        generation: i64,
    },
}

/// What one tick did.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct TickReport {
    /// Requests sent (pages + robots.txt).
    pub requests: u32,
    /// Pages learned or updated.
    pub learned: u32,
    /// Pages unchanged (304 or same content).
    pub unchanged: u32,
    /// Links skipped (robots, noindex, policy, empty).
    pub skipped: u32,
    /// Fetch failures.
    pub failed: u32,
    /// Sites finished in this tick.
    pub completed_sites: u32,
    /// Refreshes started in this tick.
    pub refreshes_started: u32,
    /// Bytes read.
    pub bytes: u64,
    /// The hourly budget stopped this tick.
    pub budget_exhausted: bool,
    /// Learning is switched off.
    pub disabled: bool,
    /// Every crawling site's requester is over `pages_per_user_per_day`.
    pub user_quota_reached: bool,
    /// Pages skipped on refresh because the sitemap's `<lastmod>` is older than the copy.
    pub skipped_by_lastmod: u32,
    /// Sitemaps read.
    pub sitemaps_read: u32,
    /// NTI-11: pages rendered with JavaScript (and learned from the rendered HTML).
    pub rendered: u32,
    /// NTI-11: renders that failed or left the site; the fetched HTML was learned instead.
    pub render_failed: u32,
    /// Change summary of every site that finished in this tick (SL-8).
    pub finished: Vec<FinishedSite>,
}

/// A site that finished a generation, with what changed (SL-8 refresh summary).
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct FinishedSite {
    pub site_id: i64,
    pub scope: String,
    pub status: String,
    pub pages_learned: i64,
    pub changes: crate::ledger::ChangeSummary,
}

/// The engine. One instance per task; several instances may share one ledger file (SQLite WAL).
pub struct SiteLearner {
    cfg: SiteLearnConfig,
    ledger: Ledger,
    catdb_dir: PathBuf,
    resolver: Arc<dyn Resolver>,
    /// NTI-71: converts office files, PDFs and e-books to Markdown (the isolated `nexus-docconv` helper), or `None`.
    converter: Option<nexus_catdb::docs::DocConverter>,
    /// NTI-11: renders pages with JavaScript (the `nexus-render` helper), or `None`.
    renderer: Option<crate::render::PageRenderer>,
}

/// Validates a requester label (provenance + quota key).
///
/// Security: allow-list `[A-Za-z0-9_.@-]{1,64}` (CWE-20, CWE-117: no log/line injection).
pub fn validate_requester(who: &str) -> Result<&str, SiteLearnError> {
    if who.is_empty()
        || who.len() > 64
        || !who
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-'))
    {
        return Err(SiteLearnError("bad_requester"));
    }
    Ok(who)
}

impl SiteLearner {
    /// Opens the ledger in `catdb_dir` (`sitelearn.ledger`) with the system resolver.
    pub fn open(cfg: SiteLearnConfig, catdb_dir: &Path) -> Result<Self, SiteLearnError> {
        Self::with_resolver(cfg, catdb_dir, Arc::new(SystemResolver))
    }

    /// Same, with a chosen resolver (tests, air-gapped setups).
    pub fn with_resolver(
        cfg: SiteLearnConfig,
        catdb_dir: &Path,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self, SiteLearnError> {
        cfg.validate()?;
        // SECURITY (CWE-732, NIST AC-3/AC-6; PC run 2026-12-12): on Windows a new file inherits its folder's ACL, and
        // on the owner's A: drive that let `Authenticated Users` modify the ledger, the `.catdb` files (and their
        // SQLite -wal/-shm files) and exported `.dbrt` models. The data folder gets one inheritable owner-only ACE
        // (inheritance from the parent cut), which also re-applies to the files already in it. Only a folder this
        // account owns is tightened; another account's folder is left as it is (documented limitation).
        #[cfg(windows)]
        restrict_data_dir(catdb_dir)?;
        let ledger = Ledger::open(catdb_dir.join(LEDGER_FILE))?;
        Ok(Self {
            cfg,
            ledger,
            catdb_dir: catdb_dir.to_path_buf(),
            resolver,
            converter: None,
            renderer: None,
        })
    }

    /// NTI-71: installs (or removes) the document converter hook. With a hook and `learn_documents` on, links to
    /// office files, PDFs and e-books are fetched (raw, capped at `max_document_bytes`), converted by the hook and
    /// learned like pages.
    ///
    /// Security: the hook must isolate the parser (the runtime's hook runs `nexus-docconv` under the CPU-parser
    /// seccomp profile; `nexus_catdb::docs::ExternalConverter` runs the same program). This crate never parses a
    /// document itself.
    pub fn set_converter(&mut self, converter: Option<nexus_catdb::docs::DocConverter>) {
        self.converter = converter;
    }

    /// NTI-11: installs (or removes) the JavaScript renderer hook. With a hook and config `render_javascript` on, a
    /// learn request may ask for `render_javascript`; each HTML page of that site is then rendered by the hook and
    /// the rendered HTML is learned.
    ///
    /// Security: the hook must render in an isolated, read-only browser limited to the site's host (the runtime's
    /// hook is `render::ExternalRenderer`, which runs the `nexus-render` helper on the CAP-306 broker).
    pub fn set_renderer(&mut self, renderer: Option<crate::render::PageRenderer>) {
        self.renderer = renderer;
    }

    /// True when "render JavaScript" can be asked for (a renderer is installed and `render_javascript` is on).
    pub fn render_on(&self) -> bool {
        self.cfg.render_javascript && self.renderer.is_some()
    }

    /// True when document links are learned (a converter is installed and `learn_documents` is on).
    pub fn documents_on(&self) -> bool {
        self.cfg.learn_documents && self.converter.is_some()
    }

    /// The config in use.
    pub fn config(&self) -> &SiteLearnConfig {
        &self.cfg
    }

    /// The ledger (read access for status pages).
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// This node's bundle signing public key (hex), created on first use (SL-7).
    pub fn public_key(&self) -> Result<String, SiteLearnError> {
        crate::bundle::public_key_hex(&self.catdb_dir)
    }

    /// Signs and returns a bundle of one learned site (SL-7). See [`crate::bundle::export`].
    pub fn export_bundle(
        &self,
        site_id: i64,
    ) -> Result<crate::bundle::SignedBundle, SiteLearnError> {
        // NXDB-53: bundles read and write catdb passages; with the NXDB sink they are refused, never answered
        // from an empty catdb file this call would create.
        self.require_catdb_sink()?;
        crate::bundle::export(&self.ledger, &self.catdb_dir, site_id)
    }

    /// Verifies and imports a peer's bundle (SL-7). Only publishers in `trusted_bundle_keys`
    /// (or this node's own key) are accepted. See [`crate::bundle::import`].
    pub fn import_bundle(
        &mut self,
        b: &crate::bundle::SignedBundle,
        catdb: &str,
        category: Option<&str>,
    ) -> Result<crate::bundle::ImportOutcome, SiteLearnError> {
        // SECURITY: imports are refused while the switch is off, like crawls (deny by default).
        if !self.cfg.enabled {
            return Err(SiteLearnError("disabled"));
        }
        // NXDB-53: an import writes catdb passages; refused with the NXDB sink (pages would land in the wrong store).
        self.require_catdb_sink()?;
        crate::bundle::import(
            &mut self.ledger,
            &self.cfg,
            &self.catdb_dir,
            b,
            catdb,
            category,
        )
    }

    /// SL-9: compiles the category a site was learned into as an arena `.dbrt` model file
    /// (kind `dbrt-from-catdb-v1`, see `nexus_catdb::dbrt_export`).
    ///
    /// * `out`: `Some(path)` (CLI: the person's choice; must not exist) or `None`: a new file
    ///   `exports/site-<id>-<unix>.dbrt` under the catdb folder (runtime op; no path from the
    ///   request, CWE-22).
    /// * `f32`: 32-bit weights.
    ///
    /// Errors: `not_found`, `not_learned` (no finished crawl or no pages), `io`, and the catdb
    /// export codes (`export_too_large`, `nothing_learned`, `exists`, ...).
    ///
    /// Security: works on the local catdb only; nothing is fetched (CWE-918). The export holds
    /// the whole category, so passages taught there by other sites or by hand are included;
    /// the person picks where the file goes.
    pub fn export_dbrt(
        &self,
        site_id: i64,
        out: Option<&std::path::Path>,
        f32: bool,
    ) -> Result<nexus_catdb::dbrt_export::DbrtExportReport, SiteLearnError> {
        // NXDB-53: `.dbrt` export compiles a catdb category; refused with the NXDB sink.
        self.require_catdb_sink()?;
        let site = self.ledger.site(site_id)?;
        if site.last_completed_at.is_none() || site.pages_learned <= 0 {
            return Err(SiteLearnError("not_learned"));
        }
        let db = CatDb::open(self.catdb_path(&site.catdb)).map_err(|e| SiteLearnError(e.0))?;
        let path = match out {
            Some(p) => p.to_path_buf(),
            None => {
                let dir = self.catdb_dir.join("exports");
                // SECURITY: owner-only folder for exported models (CWE-732).
                let mut b = std::fs::DirBuilder::new();
                b.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    b.mode(0o700);
                }
                b.create(&dir).map_err(|_| SiteLearnError("io"))?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                dir.join(format!("site-{site_id}-{now}.dbrt"))
            }
        };
        let report = db
            .export_dbrt(
                &path,
                &nexus_catdb::dbrt_export::DbrtExportOptions {
                    category: Some(site.category.clone()),
                    f32,
                },
            )
            .map_err(|e| SiteLearnError(e.0))?;
        // SECURITY (CWE-732): a `.dbrt` the person wrote outside the data folder would inherit that folder's ACL
        // on Windows; make it owner-only. A failure removes the file rather than leave it world-writable.
        #[cfg(windows)]
        if crate::winacl::restrict_to_owner(&path).is_err() {
            let _ = std::fs::remove_file(&path);
            return Err(SiteLearnError("io"));
        }
        Ok(report)
    }

    /// NXDB-53: `catdb_only` unless `sitelearn.json` `sink` is `catdb` (bundles and `.dbrt` export are catdb
    /// features).
    fn require_catdb_sink(&self) -> Result<(), SiteLearnError> {
        if self.cfg.sink == "catdb" {
            Ok(())
        } else {
            Err(SiteLearnError("catdb_only"))
        }
    }

    fn catdb_path(&self, name: &str) -> PathBuf {
        self.catdb_dir.join(format!("{name}.catdb"))
    }

    /// Handles a learn request (see the file header for the rules).
    ///
    /// Errors: `disabled`, `bad_requester`, `bad_name` (catdb), `bad_category`, URL/SSRF codes, `link_secret` (the link
    /// carries a token, a key, a session or a signature), `quota_exceeded`, `too_many_sites`, `bad_config` (out-of-range
    /// overrides).
    pub async fn request(&mut self, req: &LearnRequest) -> Result<RequestOutcome, SiteLearnError> {
        let now = now_ms();
        if !self.cfg.enabled {
            return Err(SiteLearnError("disabled"));
        }
        let who = validate_requester(&req.requested_by)?;
        validate_db_name(&req.catdb).map_err(|_| SiteLearnError("bad_name"))?;
        if req
            .refresh_days
            .is_some_and(|d| !(1..=ceiling::MAX_REFRESH_DAYS).contains(&d))
            || req.max_pages == Some(0)
        {
            return Err(SiteLearnError("bad_config"));
        }
        // NTI-11: rendering is the operator's opt-in, and needs the helper and a browser.
        if req.render_javascript {
            if !self.cfg.render_javascript {
                return Err(SiteLearnError("render_disabled"));
            }
            if self.renderer.is_none() {
                return Err(SiteLearnError("render_unavailable"));
            }
        }
        // SECURITY: per-user daily quota before any network work (CWE-770).
        if self.ledger.requests_since(who, now - DAY_MS)?
            >= self.cfg.requests_per_user_per_day as i64
        {
            return Err(SiteLearnError("quota_exceeded"));
        }
        // SECURITY: the audit row says which page was asked for, never the secret of its link (CWE-532).
        let audit_url = normalize_url(&req.url)
            .map(|u| without_secret(&u))
            .unwrap_or_else(|_| "invalid".into());
        let result = self.request_inner(req, who, now).await;
        let (site, outcome) = match &result {
            Ok(o) => (Some(outcome_site(o)), outcome_name(o)),
            Err(e) => (None, e.0),
        };
        // SECURITY: every request is audited, refused ones included (NIST AU-2/AU-3).
        self.ledger
            .log_request(now, who, &audit_url, site, outcome)?;
        result
    }

    async fn request_inner(
        &mut self,
        req: &LearnRequest,
        who: &str,
        now: i64,
    ) -> Result<RequestOutcome, SiteLearnError> {
        let seed = check_url(&req.url, &self.cfg)?;
        // SECURITY: refused before the first look-up: a site must not be learned with somebody's personal access, and the
        // link would stand in the ledger, in every passage and in shared bundles (CWE-522, CWE-598).
        if link_is_secret(seed.as_str()) {
            return Err(SiteLearnError("link_secret"));
        }
        let host = host_string(&seed)?;
        let port = seed
            .port_or_known_default()
            .ok_or(SiteLearnError("bad_url"))?;
        // SECURITY: refuse private targets at request time, not only at fetch time (CWE-918).
        let allow_private = self
            .cfg
            .insecure_allow_private_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host));
        resolve_checked(self.resolver.as_ref(), &host, port, allow_private).await?;
        let scope = SiteScope::from_seed(&seed, req.whole_host)?;

        // Dedupe: the same scope, or a learned site whose scope already covers this link.
        let covering = match self.ledger.site_id(&scope.key())? {
            Some(id) => Some(id),
            None => self.covering_site(&seed)?,
        };
        if let Some(id) = covering {
            let s = self.ledger.site(id)?;
            self.ledger.touch_request(id, now)?;
            return self.existing_outcome(s, now);
        }

        if self.ledger.site_count()? >= self.cfg.max_sites as i64 {
            return Err(SiteLearnError("too_many_sites"));
        }
        let category = match &req.category {
            Some(c) => parse_category(c)
                .map_err(|_| SiteLearnError("bad_category"))?
                .join("/"),
            None => default_category(&scope),
        };
        let refresh_days = req
            .refresh_days
            .unwrap_or_else(|| self.cfg.refresh_days_for(&category));
        let max_pages = req
            .max_pages
            .unwrap_or(self.cfg.max_pages_per_site)
            .min(self.cfg.max_pages_per_site);
        let max_depth = req
            .max_depth
            .unwrap_or(self.cfg.max_depth)
            .min(self.cfg.max_depth);
        let seed_norm = normalize_url(seed.as_str())?;
        let seed_key = key_of(&seed_norm);
        let site_key = scope.key();
        let new = NewSite {
            site_key: &site_key,
            seed_url: &seed_norm,
            scheme: &scope.scheme,
            host: &scope.host,
            port: scope.port,
            prefix: &scope.prefix,
            whole_host: req.whole_host,
            catdb: &req.catdb,
            category: &category,
            requested_by: who,
            refresh_days,
            auto_refresh: req.auto_refresh.unwrap_or(self.cfg.auto_refresh),
            max_pages,
            max_depth,
            render_js: req.render_javascript,
        };
        let id = self.ledger.insert_site(&new, &seed_key, now)?;
        // The pause this host asked for, when its robots.txt was read before (for another part of the same host).
        // A new host's robots.txt is read later by the background worker, so there the estimate can be too short.
        let known_delay = self
            .ledger
            .host(&host_key(&scope.scheme, &scope.host, scope.port))?
            .crawl_delay_ms
            .unwrap_or(0)
            .max(0) as u64;
        Ok(RequestOutcome::Accepted {
            site_id: id,
            scope: site_key,
            catdb: req.catdb.clone(),
            category,
            refresh_days,
            max_pages,
            estimated_minutes: self.estimate_minutes(max_pages, known_delay),
        })
    }

    /// Finds a site whose scope contains `seed` (same host, prefix covers the path).
    fn covering_site(&self, seed: &Url) -> Result<Option<i64>, SiteLearnError> {
        for s in self.ledger.sites()? {
            let (scheme, host, port, prefix, _) = self.ledger.site_scope(s.id)?;
            let github_repo = host == "github.com" && prefix.matches('/').count() >= 2;
            let scope = SiteScope {
                scheme,
                host,
                port,
                prefix,
                github_repo,
            };
            if scope.contains(seed) {
                return Ok(Some(s.id));
            }
        }
        Ok(None)
    }

    fn existing_outcome(&mut self, s: SiteRow, now: i64) -> Result<RequestOutcome, SiteLearnError> {
        match s.status.as_str() {
            "crawling" => Ok(RequestOutcome::InProgress {
                site_id: s.id,
                scope: s.scope,
                pages_learned: s.pages_learned,
                queued: s.queued,
            }),
            "paused" => {
                self.ledger.set_site_status(s.id, "crawling", None)?;
                Ok(RequestOutcome::InProgress {
                    site_id: s.id,
                    scope: s.scope,
                    pages_learned: s.pages_learned,
                    queued: s.queued,
                })
            }
            "failed" => {
                // Nothing was learned last time: no window applies (the daily quota still does).
                let generation = self.ledger.start_generation(s.id, now)?;
                Ok(RequestOutcome::RefreshStarted {
                    site_id: s.id,
                    scope: s.scope,
                    generation,
                })
            }
            _ => {
                // `idle` or `blocked`: the window decides.
                let last = s
                    .last_completed_at
                    .or(s.last_started_at)
                    .unwrap_or(s.created_at);
                let next_allowed_at = last + s.refresh_days * DAY_MS;
                if now < next_allowed_at {
                    Ok(RequestOutcome::AlreadyLearned {
                        site_id: s.id,
                        scope: s.scope,
                        catdb: s.catdb,
                        category: s.category,
                        pages_learned: s.pages_learned,
                        last_completed_at: last,
                        next_allowed_at,
                    })
                } else {
                    let generation = self.ledger.start_generation(s.id, now)?;
                    Ok(RequestOutcome::RefreshStarted {
                        site_id: s.id,
                        scope: s.scope,
                        generation,
                    })
                }
            }
        }
    }

    /// Rough minutes to learn `pages` (one site, one host) at the configured pace, or at the pause `crawl_delay_ms`
    /// that the host asks for in its robots.txt when that is longer (0: none known).
    pub fn estimate_minutes(&self, pages: u32, crawl_delay_ms: u64) -> u64 {
        let c = &self.cfg;
        let per_hour_tick = c.pages_per_tick as u64 * 3600 / c.tick_secs.max(1);
        let per_hour_host = 3_600_000 / c.min_host_delay_ms.max(crawl_delay_ms).max(1);
        let per_hour = per_hour_tick
            .min(per_hour_host)
            .min(c.max_pages_per_hour as u64)
            .max(1);
        (pages as u64 * 60).div_ceil(per_hour)
    }

    /// Changes a site's refresh window / background refresh.
    pub fn set_refresh(
        &self,
        site_id: i64,
        refresh_days: u32,
        auto_refresh: bool,
    ) -> Result<(), SiteLearnError> {
        if !(1..=ceiling::MAX_REFRESH_DAYS).contains(&refresh_days) {
            return Err(SiteLearnError("bad_config"));
        }
        self.ledger
            .set_site_refresh(site_id, refresh_days, auto_refresh)
    }

    /// Pauses (`true`) or resumes a site's crawl.
    pub fn pause(&self, site_id: i64, paused: bool) -> Result<(), SiteLearnError> {
        let s = self.ledger.site(site_id)?;
        match (paused, s.status.as_str()) {
            (true, "crawling") => self.ledger.set_site_status(site_id, "paused", None),
            (false, "paused") => self.ledger.set_site_status(site_id, "crawling", None),
            _ => Ok(()),
        }
    }

    /// Removes a site from the ledger; with `forget_passages`, also forgets every passage it
    /// taught from its catdb (exact forget, overwritten on disk) and prunes the site's categories
    /// that are left with no passage. Returns passages forgotten.
    ///
    /// The ledger entry goes last: when the store cannot be edited, the call fails, the site is still listed, and the same
    /// call finishes the work later. A passage that did not come from the site's pages stays (CWE-639).
    pub fn forget_site(
        &mut self,
        site_id: i64,
        forget_passages: bool,
    ) -> Result<usize, SiteLearnError> {
        let s = self.ledger.site(site_id)?;
        let ids = self.ledger.all_passages(site_id)?;
        let mut n = 0;
        if forget_passages && !ids.is_empty() {
            // NXDB-53: the configured sink (catdb, or an NXDB store).
            let mut db = crate::sink::open(&self.cfg.sink, &self.catdb_dir, &s.catdb)?;
            for (id, link) in ids {
                match db.forget(id, &link) {
                    Ok(_) => n += 1,
                    Err(e) if e.0 == "not_found" => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if forget_passages {
            // SL-PC-7: drop the site's categories left empty (others' passages keep theirs).
            let mut db = crate::sink::open(&self.cfg.sink, &self.catdb_dir, &s.catdb)?;
            db.prune_empty(&s.category)?;
        }
        self.ledger.delete_site(site_id)?;
        Ok(n)
    }

    /// One slice of background work (see the file header). `max_wait` bounds how long the tick
    /// may sleep waiting for a host's delay (the background loop passes most of `tick_secs`).
    pub async fn tick(&mut self, max_wait: Duration) -> Result<TickReport, SiteLearnError> {
        let mut rep = TickReport::default();
        if !self.cfg.enabled {
            rep.disabled = true;
            return Ok(rep);
        }
        let started = Instant::now();
        let now = now_ms();
        for id in self.ledger.due_refreshes(now)? {
            self.ledger.start_generation(id, now)?;
            rep.refreshes_started += 1;
        }
        while rep.requests < self.cfg.pages_per_tick {
            let now = now_ms();
            let (pages, bytes) = self.ledger.usage(now)?;
            // SECURITY: global hourly budget protects the user's connection and the targets (CWE-770).
            if pages >= self.cfg.max_pages_per_hour as i64
                || bytes >= self.cfg.max_bytes_per_hour as i64
            {
                rep.budget_exhausted = true;
                break;
            }
            let sites = self.ledger.crawling_sites()?;
            if sites.is_empty() {
                break;
            }
            let mut ready = None;
            let mut earliest = i64::MAX;
            let mut over_quota = 0usize;
            let n_sites = sites.len();
            for id in sites {
                // SECURITY: per-requester daily page quota (CWE-770, SL-6).
                let who = self.ledger.site(id)?.requested_by;
                if self.ledger.user_pages_today(&who, now)?
                    >= self.cfg.pages_per_user_per_day as i64
                {
                    over_quota += 1;
                    continue;
                }
                let (scheme, host, port, _, _) = self.ledger.site_scope(id)?;
                let h = self.ledger.host(&host_key(&scheme, &host, port))?;
                if h.next_at <= now {
                    ready = Some(id);
                    break;
                }
                earliest = earliest.min(h.next_at);
            }
            if over_quota == n_sites {
                rep.user_quota_reached = true;
                break;
            }
            match ready {
                Some(id) => self.step(id, &mut rep).await?,
                None if earliest == i64::MAX => break,
                None => {
                    let wait = Duration::from_millis((earliest - now).max(0) as u64);
                    if started.elapsed() + wait > max_wait {
                        break;
                    }
                    tokio::time::sleep(wait).await;
                }
            }
        }
        Ok(rep)
    }

    /// Background updater: ticks every `tick_secs` until `stop` turns true.
    pub async fn run(mut self, mut stop: tokio::sync::watch::Receiver<bool>) {
        let period = Duration::from_secs(self.cfg.tick_secs);
        loop {
            if *stop.borrow() {
                return;
            }
            // Errors are fixed codes; a failed tick is retried next period.
            let _ = self.tick(period.mul_f32(0.8)).await;
            tokio::select! {
                _ = tokio::time::sleep(period) => {}
                _ = stop.changed() => {}
            }
        }
    }

    /// One unit of work for one site: robots.txt, or one page.
    async fn step(&mut self, site_id: i64, rep: &mut TickReport) -> Result<(), SiteLearnError> {
        let now = now_ms();
        self.ledger.served(site_id, now)?;
        let site = self.ledger.site(site_id)?;
        let (scheme, host, port, prefix, _) = self.ledger.site_scope(site_id)?;
        let hk = host_key(&scheme, &host, port);
        let github_repo = host == "github.com" && prefix.matches('/').count() >= 2;
        let scope = SiteScope {
            scheme: scheme.clone(),
            host: host.clone(),
            port,
            prefix,
            github_repo,
        };
        let mut h = self.ledger.host(&hk)?;

        // 1. robots.txt (cached).
        let stale = match (h.robots_state.as_deref(), h.robots_fetched_at) {
            (Some("unreachable"), Some(t)) => now - t > ROBOTS_RETRY_MS,
            (Some(_), Some(t)) => now - t > ROBOTS_TTL_MS,
            _ => true,
        };
        if stale {
            self.fetch_robots(&scope, &hk, &mut h, rep).await?;
            return Ok(());
        }
        let robots = match h.robots_state.as_deref() {
            Some("ok") => Robots::parse(h.robots.as_deref().unwrap_or(""), USER_AGENT_TOKEN),
            Some("unreachable") => Robots::disallow_all(),
            _ => Robots::allow_all(),
        };
        if robots
            .crawl_delay_ms
            .is_some_and(|d| d > ceiling::MAX_CRAWL_DELAY_MS)
        {
            self.ledger
                .set_site_status(site_id, "blocked", Some("crawl_delay_too_long"))?;
            return Ok(());
        }

        // 2. sitemaps: seed once per site (rows are re-queued by every refresh generation).
        if self.cfg.use_sitemaps
            && self.cfg.max_sitemaps_per_site > 0
            && self.ledger.sitemap_count(site_id)? == 0
        {
            let listed: Vec<String> = robots.sitemaps.clone();
            let candidates = if listed.is_empty() {
                vec![format!("{hk}/sitemap.xml")]
            } else {
                listed
            };
            for sm in candidates
                .into_iter()
                .take(self.cfg.max_sitemaps_per_site as usize)
            {
                self.enqueue_sitemap(&site, &scope, &sm, now)?;
            }
        }

        // 3. next link.
        let Some(link) = self.ledger.next_queued(site_id)? else {
            self.finish(site_id, now, rep)?;
            return Ok(());
        };
        // SL-PC-6: cap on pages learned IN THIS GENERATION, not the cumulative
        // lifetime `pages_learned`. A site already at its lifetime cap (e.g. 20/20
        // after its first crawl) must still be able to refresh — using
        // `pages_learned` here dropped the whole re-queued frontier as `page_cap`
        // on the first tick of every refresh, so no page was ever revalidated.
        let learned_this_generation = self.ledger.pages_in_generation(site_id, site.generation)?;
        if learned_this_generation >= site.max_pages {
            // Page cap reached for this generation: drop the rest of the queue.
            while let Some(l) = self.ledger.next_queued(site_id)? {
                self.ledger
                    .mark(site_id, &l.url_key, "skipped", Some("page_cap"), false)?;
            }
            self.finish(site_id, now, rep)?;
            return Ok(());
        }
        // SECURITY: never opened and never learned (CWE-522, CWE-598). Rows of an older version still hold the whole link
        // and are left as they are; new ones hold it without its secret and come here again with every refresh.
        if link_is_secret(&link.url) {
            self.skip_secret_link(&site, &link, rep)?;
            return Ok(());
        }
        if link.attempts >= MAX_ATTEMPTS {
            self.ledger.mark(
                site_id,
                &link.url_key,
                "failed",
                Some("too_many_attempts"),
                false,
            )?;
            rep.failed += 1;
            return Ok(());
        }
        let Ok(url) = Url::parse(&link.url) else {
            self.ledger
                .mark(site_id, &link.url_key, "skipped", Some("bad_url"), false)?;
            rep.skipped += 1;
            return Ok(());
        };
        let pq = match url.query() {
            Some(q) => format!("{}?{}", url.path(), q),
            None => url.path().to_string(),
        };
        if !robots.allowed(&pq) {
            // No request is sent for a disallowed link.
            self.ledger.mark(
                site_id,
                &link.url_key,
                "skipped",
                Some("robots_disallowed"),
                false,
            )?;
            rep.skipped += 1;
            return Ok(());
        }
        if link.kind == "sitemap" {
            return self
                .read_sitemap(&site, &scope, &hk, &mut h, &robots, &link, &url, rep)
                .await;
        }

        // 4. fetch (conditional when we have validators).
        let prev = self.ledger.page(site_id, &link.url_key)?;
        // The sitemap says the page has not changed since our copy: no request at all (SL-3).
        if let (Some(p), Some(lm)) = (&prev, link.lastmod) {
            if p.passage_id.is_some() && p.fetched_at >= lm && p.generation < site.generation {
                self.ledger
                    .page_current(site_id, &link.url_key, site.generation)?;
                self.ledger
                    .mark(site_id, &link.url_key, "done", None, false)?;
                rep.unchanged += 1;
                rep.skipped_by_lastmod += 1;
                return Ok(());
            }
        }
        let docs = self.documents_on();
        let in_scope = |u: &Url| scope.contains_with(u, docs);
        let res = fetch(
            &self.cfg,
            self.resolver.as_ref(),
            &url,
            if docs {
                Purpose::PageOrDocument
            } else {
                Purpose::Page
            },
            &in_scope,
            prev.as_ref().and_then(|p| p.etag.as_deref()),
            prev.as_ref().and_then(|p| p.last_modified.as_deref()),
        )
        .await;
        rep.requests += 1;
        let delay = self.host_delay(&robots);
        let now = now_ms();
        match res {
            Err(e) => {
                rep.bytes += e.bytes;
                rep.failed += 1;
                self.ledger.add_usage(now, 1, e.bytes as i64)?;
                self.ledger.add_user_pages(&site.requested_by, now, 1)?;
                // The site removed a page we learned: forget it too (SL-8 `removed`).
                if matches!(e.status, Some(404) | Some(410)) {
                    if let Some(p) = &prev {
                        self.forget_page(&site.catdb, p)?;
                        self.ledger.remove_page(site_id, &link.url_key)?;
                        self.ledger.record_change(
                            site_id,
                            site.generation,
                            now,
                            &link.url,
                            "removed",
                            &p.title,
                        )?;
                    }
                }
                // Back-off: Retry-After when given, else doubling from the host delay.
                h.errors += 1;
                h.backoff_ms = match e.retry_after_ms {
                    Some(ms) => ms as i64,
                    None if is_retryable(e.code.0, e.status) => {
                        (h.backoff_ms.max(delay / 2) * 2).min(MAX_BACKOFF_MS)
                    }
                    None => 0,
                };
                h.next_at = now + delay + h.backoff_ms;
                self.ledger.put_host(&hk, &h)?;
                if is_retryable(e.code.0, e.status) {
                    self.ledger
                        .mark(site_id, &link.url_key, "queued", Some(e.code.0), true)?;
                } else {
                    self.ledger
                        .mark(site_id, &link.url_key, "skipped", Some(e.code.0), true)?;
                }
                if link.depth == 0 && site.pages_learned == 0 {
                    self.ledger
                        .set_site_status(site_id, "crawling", Some(e.code.0))?;
                }
            }
            Ok(mut f) => {
                rep.bytes += f.bytes;
                self.ledger.add_usage(now, 1, f.bytes as i64)?;
                self.ledger.add_user_pages(&site.requested_by, now, 1)?;
                h.errors = 0;
                h.backoff_ms = 0;
                h.next_at = now + delay;
                self.ledger.put_host(&hk, &h)?;
                // NTI-71: a document is converted by the hook (isolated helper) on the blocking pool, then learned
                // as Markdown like any page. A refused document is skipped with a fixed code (CWE-209).
                if let (Some(label), Some(conv)) = (f.doc_label, self.converter.clone()) {
                    let raw = std::mem::take(&mut f.raw);
                    let md = tokio::task::spawn_blocking(move || conv(&raw, label))
                        .await
                        .unwrap_or_else(|_| Err("docconv-task-failed".into()));
                    match md {
                        Ok(md) => {
                            f.body = md;
                            f.content_type = "text/markdown".into();
                            f.doc_label = None;
                        }
                        Err(code) => {
                            let reason = if code.starts_with("docconv-needs-ocr") {
                                "document_needs_ocr"
                            } else {
                                "document_not_converted"
                            };
                            self.ledger.mark(
                                site_id,
                                &link.url_key,
                                "skipped",
                                Some(reason),
                                false,
                            )?;
                            rep.skipped += 1;
                            return Ok(());
                        }
                    }
                }
                // NTI-11: a site learned with "render JavaScript" has each HTML page rendered too; the rendered HTML
                // (text and links the scripts added) replaces the fetched shell. A failed render keeps the fetched
                // HTML, so a refusal never loses what plain fetching would learn.
                if site.render_js
                    && f.status == 200
                    && f.doc_label.is_none()
                    && is_html(&f.content_type)
                {
                    match self.render_page(&scope, &f.final_url).await {
                        Some(html) => {
                            f.body = html;
                            rep.rendered += 1;
                        }
                        None => rep.render_failed += 1,
                    }
                }
                self.learn_page(&site, &scope, &link, prev, f, rep, now)?;
            }
        }
        Ok(())
    }

    /// NTI-11: renders one fetched page with the hook and returns its rendered HTML, or `None` (no hook, a refusal,
    /// or the page navigated out of the site's scope).
    ///
    /// # Security
    /// The renderer may reach only the site's own host (CWE-918); a host the operator allowed to be private is passed
    /// with the one address checked here (`resolve_checked`), so the browser cannot be pointed at another private
    /// address. The result is untrusted: it is cut at `max_page_bytes` and goes through the same extractor and
    /// scrubber as a fetched page. A page that navigated itself out of scope is not learned from (CWE-601).
    async fn render_page(&mut self, scope: &SiteScope, url: &Url) -> Option<String> {
        let hook = self.renderer.clone()?;
        let host = host_string(url).ok()?;
        let port = url.port_or_known_default()?;
        let allow_private = self
            .cfg
            .insecure_allow_private_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host));
        let mut private = Vec::new();
        if allow_private {
            let addr = resolve_checked(self.resolver.as_ref(), &host, port, true)
                .await
                .ok()?;
            private.push((host.clone(), addr));
        }
        let req = crate::render::RenderRequest {
            url: url.to_string(),
            allow_hosts: vec![host],
            plain_http: url.scheme() == "http",
            private,
            timeout: Duration::from_secs(self.cfg.timeout_secs.clamp(5, 120)),
            // Characters, not bytes; the byte cap is applied below.
            max_chars: usize::try_from(self.cfg.max_page_bytes)
                .unwrap_or(usize::MAX)
                .min(2 * 1024 * 1024),
        };
        let page = tokio::task::spawn_blocking(move || hook(&req))
            .await
            .ok()?
            .ok()?;
        let final_url = Url::parse(&page.final_url).ok()?;
        // SECURITY: the rendered page must still be inside the site (a script may have navigated elsewhere).
        if !scope.contains_with(&final_url, false) {
            return None;
        }
        let mut html = page.html;
        let cap = usize::try_from(self.cfg.max_page_bytes).unwrap_or(usize::MAX);
        if html.len() > cap {
            let mut end = cap;
            while !html.is_char_boundary(end) {
                end -= 1;
            }
            html.truncate(end);
        }
        Some(html)
    }

    /// Effective per-host gap: max(config gap, robots Crawl-delay).
    fn host_delay(&self, robots: &Robots) -> i64 {
        (self
            .cfg
            .min_host_delay_ms
            .max(robots.crawl_delay_ms.unwrap_or(0)))
        .min(ceiling::MAX_CRAWL_DELAY_MS) as i64
    }

    async fn fetch_robots(
        &mut self,
        scope: &SiteScope,
        hk: &str,
        h: &mut HostRow,
        rep: &mut TickReport,
    ) -> Result<(), SiteLearnError> {
        let robots_url =
            Url::parse(&format!("{hk}/robots.txt")).map_err(|_| SiteLearnError("bad_url"))?;
        let same_host = |u: &Url| host_string(u).ok().as_deref() == Some(scope.host.as_str());
        let res = fetch(
            &self.cfg,
            self.resolver.as_ref(),
            &robots_url,
            Purpose::Robots,
            &same_host,
            None,
            None,
        )
        .await;
        rep.requests += 1;
        let now = now_ms();
        h.robots_fetched_at = Some(now);
        let bytes = match res {
            Ok(f) => {
                let r = Robots::parse(&f.body, USER_AGENT_TOKEN);
                h.robots_state = Some("ok".into());
                h.crawl_delay_ms = r.crawl_delay_ms.map(|d| d as i64);
                // SECURITY: the file may name a sitemap by a link that lets its holder in (CWE-532).
                h.robots = Some(robots_without_secrets(&f.body));
                f.bytes
            }
            // RFC 9309: 4xx = no restrictions.
            Err(e)
                if e.status
                    .is_some_and(|s| (400..500).contains(&s) && s != 429) =>
            {
                h.robots_state = Some("none".into());
                h.robots = None;
                h.crawl_delay_ms = None;
                e.bytes
            }
            // RFC 9309: 5xx / unreachable = assume complete disallow, retry later.
            Err(e) => {
                h.robots_state = Some("unreachable".into());
                h.robots = None;
                e.bytes
            }
        };
        rep.bytes += bytes;
        self.ledger.add_usage(now, 1, bytes as i64)?;
        h.next_at = now
            + self
                .cfg
                .min_host_delay_ms
                .max(h.crawl_delay_ms.unwrap_or(0).max(0) as u64)
                .min(ceiling::MAX_CRAWL_DELAY_MS) as i64;
        self.ledger.put_host(hk, h)?;
        Ok(())
    }

    /// Finishes a site's generation and reports what changed (SL-8).
    fn finish(
        &mut self,
        site_id: i64,
        now: i64,
        rep: &mut TickReport,
    ) -> Result<(), SiteLearnError> {
        self.ledger.complete_site(site_id, now)?;
        rep.completed_sites += 1;
        let s = self.ledger.site(site_id)?;
        let changes = self.ledger.change_summary(site_id, s.generation)?;
        rep.finished.push(FinishedSite {
            site_id,
            scope: s.scope,
            status: s.status,
            pages_learned: s.pages_learned,
            changes,
        });
        Ok(())
    }

    /// Marks a queued link that lets its holder in as skipped, with the code `link_secret`.
    fn skip_secret_link(
        &self,
        site: &SiteRow,
        link: &crate::ledger::QueuedLink,
        rep: &mut TickReport,
    ) -> Result<(), SiteLearnError> {
        self.ledger.mark(
            site.id,
            &link.url_key,
            "skipped",
            Some("link_secret"),
            false,
        )?;
        rep.skipped += 1;
        if link.depth == 0 && site.pages_learned == 0 {
            // The site's own start link, from an older version: its state says why nothing is learned.
            self.ledger
                .set_site_status(site.id, "crawling", Some("link_secret"))?;
        }
        Ok(())
    }

    /// Adds a link found on a page or in a sitemap to the queue. A link that lets its holder in gets a row that says so,
    /// without the secret, and is not opened: one row for a page, however often its token changes.
    ///
    /// * `norm`: the normalised link. `kind`: `page` or `sitemap`. `lastmod`: from the sitemap, when it has one.
    /// * Returns whether the row is new.
    ///
    /// Security: CWE-522, CWE-598, CWE-532, CWE-770.
    fn enqueue_found(
        &self,
        site: &SiteRow,
        norm: &str,
        depth: i64,
        now: i64,
        kind: &str,
        lastmod: Option<i64>,
    ) -> Result<bool, SiteLearnError> {
        let secret = link_is_secret(norm);
        let shown = without_secret(norm);
        let key = key_of(&shown);
        let lastmod = lastmod.filter(|_| !secret);
        let new = self.ledger.enqueue_kind(
            site.id,
            &key,
            &shown,
            depth,
            now,
            site.generation,
            kind,
            lastmod,
        )?;
        if secret {
            self.ledger
                .mark(site.id, &key, "skipped", Some("link_secret"), false)?;
        }
        Ok(new)
    }

    /// Queues one sitemap link if it is on the site's own host and the per-site cap allows.
    fn enqueue_sitemap(
        &self,
        site: &SiteRow,
        scope: &SiteScope,
        raw: &str,
        now: i64,
    ) -> Result<bool, SiteLearnError> {
        if self.ledger.sitemap_count(site.id)? >= self.cfg.max_sitemaps_per_site as i64 {
            return Ok(false);
        }
        let Ok(u) = check_url(raw, &self.cfg) else {
            return Ok(false);
        };
        // SECURITY: a sitemap must live on the site's own scheme/host/port (CWE-918).
        if host_string(&u).ok().as_deref() != Some(scope.host.as_str())
            || u.scheme() != scope.scheme
            || u.port_or_known_default() != Some(scope.port)
        {
            return Ok(false);
        }
        let Ok(norm) = normalize_url(u.as_str()) else {
            return Ok(false);
        };
        self.enqueue_found(site, &norm, 0, now, "sitemap", None)
    }

    /// Fetches and reads one sitemap: child sitemaps and in-scope page links (with `<lastmod>`).
    #[allow(clippy::too_many_arguments)]
    async fn read_sitemap(
        &mut self,
        site: &SiteRow,
        scope: &SiteScope,
        hk: &str,
        h: &mut HostRow,
        robots: &Robots,
        link: &crate::ledger::QueuedLink,
        url: &Url,
        rep: &mut TickReport,
    ) -> Result<(), SiteLearnError> {
        let same_host = |u: &Url| host_string(u).ok().as_deref() == Some(scope.host.as_str());
        let res = fetch(
            &self.cfg,
            self.resolver.as_ref(),
            url,
            Purpose::Sitemap,
            &same_host,
            None,
            None,
        )
        .await;
        rep.requests += 1;
        let now = now_ms();
        let delay = self.host_delay(robots);
        h.next_at = now + delay;
        self.ledger.put_host(hk, h)?;
        let f = match res {
            Ok(f) => f,
            Err(e) => {
                rep.bytes += e.bytes;
                self.ledger.add_usage(now, 1, e.bytes as i64)?;
                // A missing sitemap is normal (the default `/sitemap.xml` guess): no retry.
                self.ledger
                    .mark(site.id, &link.url_key, "skipped", Some(e.code.0), true)?;
                return Ok(());
            }
        };
        rep.bytes += f.bytes;
        rep.sitemaps_read += 1;
        self.ledger.add_usage(now, 1, f.bytes as i64)?;
        let sm = crate::sitemap::parse(&f.body);
        for child in &sm.sitemaps {
            self.enqueue_sitemap(site, scope, child, now)?;
        }
        if site.max_depth >= 1 {
            let cap = site.max_pages * 4;
            let mut size = self.ledger.frontier_size(site.id)?;
            for (loc, lastmod) in &sm.urls {
                if size >= cap {
                    break;
                }
                let Ok(u) = check_url(loc, &self.cfg) else {
                    continue;
                };
                if !scope.contains_with(&u, self.documents_on()) {
                    continue;
                }
                let Ok(norm) = normalize_url(u.as_str()) else {
                    continue;
                };
                if self.enqueue_found(site, &norm, 1, now, "page", *lastmod)? {
                    size += 1;
                }
            }
        }
        self.ledger
            .mark(site.id, &link.url_key, "done", None, false)?;
        Ok(())
    }

    /// Forgets the passages of one learned page (missing ones, and those that did not come from it, are left alone).
    fn forget_page(&self, catdb: &str, page: &PageRow) -> Result<(), SiteLearnError> {
        let mut all: Vec<i64> = page.passage_ids.clone();
        all.extend(page.passage_id);
        all.sort_unstable();
        all.dedup();
        if all.is_empty() {
            return Ok(());
        }
        let mut db = crate::sink::open(&self.cfg.sink, &self.catdb_dir, catdb)?;
        for id in all {
            match db.forget(id, &page.url) {
                Ok(_) => {}
                Err(e) if e.0 == "not_found" => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn learn_page(
        &mut self,
        site: &SiteRow,
        scope: &SiteScope,
        link: &crate::ledger::QueuedLink,
        prev: Option<PageRow>,
        f: crate::fetch::Fetched,
        rep: &mut TickReport,
        now: i64,
    ) -> Result<(), SiteLearnError> {
        if f.status == 304 {
            self.ledger
                .page_unchanged(site.id, &link.url_key, now, site.generation)?;
            self.ledger
                .mark(site.id, &link.url_key, "done", None, false)?;
            rep.unchanged += 1;
            return Ok(());
        }
        let ex = extract(&f.body, &f.content_type);
        // Links first (a noindex page may still be followed unless nofollow).
        if !(ex.nofollow || f.nofollow) && (link.depth as u32) < site.max_depth as u32 {
            let docs = self.documents_on();
            let cap = site.max_pages * 4;
            let mut size = self.ledger.frontier_size(site.id)?;
            // GitHub draws folder lists with a script; take folder/file links from the page's embedded JSON too
            // (PC run SL-PC-2). They are untrusted like any href and pass the same scope + SSRF checks below.
            let gh: Vec<String> = if scope.github_repo && f.content_type.contains("html") {
                crate::github::embedded_tree_links(&f.body, &scope.prefix)
            } else {
                Vec::new()
            };
            for href in ex.links.iter().chain(gh.iter()) {
                if size >= cap {
                    break;
                }
                let Ok(mut next) = f.final_url.join(href) else {
                    continue;
                };
                next.set_fragment(None);
                if check_url(next.as_str(), &self.cfg).is_err() || !scope.contains_with(&next, docs)
                {
                    continue;
                }
                let Ok(norm) = normalize_url(next.as_str()) else {
                    continue;
                };
                if self.enqueue_found(site, &norm, link.depth + 1, now, "page", None)? {
                    size += 1;
                }
            }
        }
        if ex.noindex || f.noindex {
            // The site asked not to be indexed: forget any copy learned earlier.
            if let Some(p) = &prev {
                self.forget_page(&site.catdb, p)?;
                self.ledger.remove_page(site.id, &link.url_key)?;
                self.ledger.record_change(
                    site.id,
                    site.generation,
                    now,
                    &link.url,
                    "removed",
                    &p.title,
                )?;
            }
            self.ledger
                .mark(site.id, &link.url_key, "skipped", Some("noindex"), false)?;
            rep.skipped += 1;
            return Ok(());
        }
        // SECURITY: secrets out before anything is stored (CWE-312), and no control characters, which a store refuses
        // (CWE-150).
        let (text, red1) = scrub(&without_controls(&ex.text));
        let (title, red2) = scrub(&without_controls(&ex.title).replace(['\n', '\t'], " "));
        let title = if title.is_empty() {
            link.url.clone()
        } else {
            title
        };
        let title = truncate_bytes(&title, 1200);
        let sha = hex::encode(Sha256::digest(text.as_bytes()));
        if prev
            .as_ref()
            .is_some_and(|p| p.content_sha256 == sha && p.passage_id.is_some())
        {
            self.ledger
                .page_unchanged(site.id, &link.url_key, now, site.generation)?;
            self.ledger
                .mark(site.id, &link.url_key, "done", None, false)?;
            rep.unchanged += 1;
            return Ok(());
        }
        // SL-5: heading-aware chunks, one catdb passage each.
        let chunks: Vec<String> =
            crate::chunk::chunk(&title, &link.url, &text, self.cfg.chunk_chars as usize)
                .into_iter()
                .map(|c| truncate_bytes(&c, nexus_catdb::db::MAX_TEXT_BYTES))
                .collect();
        // SECURITY: a redirect may have added a session or a token to the address; neither the category nor the noted
        // address holds it (CWE-598, CWE-532).
        let shown = without_secret(f.final_url.as_str());
        let category = Url::parse(&shown).map_or_else(
            |_| site.category.clone(),
            |u| page_category(&site.category, scope, &u),
        );
        // NXDB-53: the configured sink (catdb, or an NXDB store).
        let mut db = crate::sink::open(&self.cfg.sink, &self.catdb_dir, &site.catdb)?;
        let mut ids: Vec<i64> = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            // Chunk 0 goes through the research cache (one current copy per link, provenance key);
            // the others are plain passages whose source names the link and part.
            let r = if i == 0 {
                db.remember(&link.url, &title, c, &category)
            } else {
                db.teach(&category, c, &format!("{}#part-{}", link.url, i + 1))
                    .map(|id| vec![id])
            };
            match r {
                Ok(out) => ids.extend(out),
                Err(e) if e.0 == "no_tokens" || e.0 == "empty_text" => {}
                // The store itself refuses this link: the page is skipped, and the round goes on (CWE-835).
                Err(e) if e.0 == "link_secret" => {
                    return self.skip_secret_link(site, link, rep);
                }
                Err(e) if e.0 == "not_storable" => {
                    // A page is held whole or not at all: its new parts go, and so does its older copy.
                    let old = prev.as_ref().map(|p| (&p.passage_ids, p.passage_id));
                    let old = old
                        .into_iter()
                        .flat_map(|(all, first)| all.iter().copied().chain(first));
                    for id in ids.iter().copied().chain(old) {
                        match db.forget(id, &link.url) {
                            Ok(()) => {}
                            Err(e) if e.0 == "not_found" => {}
                            Err(e) => return Err(e),
                        }
                    }
                    if prev.is_some() {
                        self.ledger.remove_page(site.id, &link.url_key)?;
                    }
                    self.ledger
                        .mark(site.id, &link.url_key, "skipped", Some(e.0), false)?;
                    rep.skipped += 1;
                    return Ok(());
                }
                Err(e) => {
                    // The store may take it later, but not without end (CWE-835): each try counts.
                    self.ledger
                        .mark(site.id, &link.url_key, "queued", Some(e.0), true)?;
                    return Err(e);
                }
            }
        }
        // Old chunks that are not part of the new copy are forgotten (exact, secure delete).
        if let Some(p) = &prev {
            let mut old = p.passage_ids.clone();
            old.extend(p.passage_id);
            for id in old {
                if !ids.contains(&id) {
                    match db.forget(id, &p.url) {
                        Ok(_) => {}
                        Err(e) if e.0 == "not_found" => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        if ids.is_empty() {
            if prev.is_some() {
                self.ledger.remove_page(site.id, &link.url_key)?;
            }
            self.ledger
                .mark(site.id, &link.url_key, "skipped", Some("empty"), false)?;
            rep.skipped += 1;
            return Ok(());
        }
        let kind = if prev.as_ref().is_some_and(|p| p.passage_id.is_some()) {
            "changed"
        } else {
            "new"
        };
        self.ledger.upsert_page(
            site.id,
            &link.url_key,
            &PageRow {
                url: link.url.clone(),
                final_url: shown,
                title: title.clone(),
                fetched_at: now,
                http_status: f.status as i64,
                etag: f.etag,
                last_modified: f.last_modified,
                content_sha256: sha,
                passage_id: ids.first().copied(),
                redactions: (red1 + red2) as i64,
                bytes: f.bytes as i64,
                requested_by: site.requested_by.clone(),
                generation: site.generation,
                passage_ids: ids,
            },
        )?;
        self.ledger
            .record_change(site.id, site.generation, now, &link.url, kind, &title)?;
        self.ledger
            .mark(site.id, &link.url_key, "done", None, false)?;
        rep.learned += 1;
        Ok(())
    }
}

/// NTI-11: media types that are rendered with JavaScript (HTML only; text and Markdown have no scripts).
fn is_html(content_type: &str) -> bool {
    matches!(content_type, "text/html" | "application/xhtml+xml")
}

/// `scheme://host:port` (the politeness unit).
pub fn host_key(scheme: &str, host: &str, port: u16) -> String {
    format!("{scheme}://{host}:{port}")
}

/// Frontier key of a normalised link (SHA-256, same as catdb's research key).
fn key_of(norm: &str) -> String {
    nexus_catdb::research::url_key(norm)
}

/// Windows only: makes the site-learning data folder owner-only (inheritable), creating it if needed.
///
/// Errors: `io` when the folder cannot be created or its ACL cannot be set.
///
/// Security: CWE-732. The ACL comes from this process's own token (see `winacl`). A folder owned by another
/// account is not changed, so a shared folder chosen on purpose keeps its sharing.
#[cfg(windows)]
fn restrict_data_dir(dir: &Path) -> Result<(), SiteLearnError> {
    std::fs::create_dir_all(dir).map_err(|_| SiteLearnError("io"))?;
    if crate::winacl::owned_by_current_user(dir).map_err(|_| SiteLearnError("io"))? {
        crate::winacl::restrict_dir_to_owner(dir).map_err(|_| SiteLearnError("io"))?;
    }
    Ok(())
}

/// Sub-category for a page: the site's category plus the page's section under the scope
/// (GitHub: the folder after `tree|blob/<branch>/`, or `wiki`). Depth stays within catdb's limit.
pub fn page_category(base: &str, scope: &SiteScope, u: &Url) -> String {
    let rest = u
        .path()
        .get(scope.prefix.len()..)
        .unwrap_or("")
        .trim_matches('/');
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    let section = if scope.github_repo {
        match segs.as_slice() {
            ["tree" | "blob", _branch, first, ..] if segs.len() > 3 || segs[0] == "tree" => {
                Some(*first)
            }
            ["wiki", ..] => Some("wiki"),
            _ => None,
        }
    } else if segs.len() > 1 {
        segs.first().copied()
    } else {
        None
    };
    let base_depth = base.split('/').count();
    match section.map(slug).filter(|s| !s.is_empty()) {
        Some(s) if base_depth < nexus_catdb::db::MAX_DEPTH => format!("{base}/{s}"),
        _ => base.to_string(),
    }
}

/// Control characters other than line break and tab become spaces.
fn without_controls(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// A robots.txt as it is written down: `Sitemap:` lines whose link lets its holder in hold it without its parameters
/// ([`without_secret`]). Every other line stays as it is.
fn robots_without_secrets(body: &str) -> String {
    let line = |l: &str| match l.split_once(':') {
        Some((key, link))
            if key.trim().eq_ignore_ascii_case("sitemap") && link_is_secret(link.trim()) =>
        {
            format!("{key}: {}", without_secret(link.trim()))
        }
        _ => l.to_string(),
    };
    body.lines().map(line).collect::<Vec<_>>().join("\n")
}

fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

/// Network trouble and server overload are retried; policy refusals are not.
fn is_retryable(code: &str, status: Option<u16>) -> bool {
    match code {
        "timeout" | "fetch_failed" | "dns_failed" => true,
        "http_status" => status.is_some_and(|s| s == 429 || s >= 500),
        _ => false,
    }
}

fn outcome_site(o: &RequestOutcome) -> i64 {
    match o {
        RequestOutcome::Accepted { site_id, .. }
        | RequestOutcome::AlreadyLearned { site_id, .. }
        | RequestOutcome::InProgress { site_id, .. }
        | RequestOutcome::RefreshStarted { site_id, .. } => *site_id,
    }
}

fn outcome_name(o: &RequestOutcome) -> &'static str {
    match o {
        RequestOutcome::Accepted { .. } => "accepted",
        RequestOutcome::AlreadyLearned { .. } => "already_learned",
        RequestOutcome::InProgress { .. } => "in_progress",
        RequestOutcome::RefreshStarted { .. } => "refresh_started",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_sections() {
        let seed = Url::parse("https://github.com/o/r").unwrap();
        let s = SiteScope::from_seed(&seed, false).unwrap();
        let c = |l: &str| page_category("web/github-com/o-r", &s, &Url::parse(l).unwrap());
        assert_eq!(c("https://github.com/o/r"), "web/github-com/o-r");
        assert_eq!(
            c("https://github.com/o/r/tree/main/docs"),
            "web/github-com/o-r/docs"
        );
        assert_eq!(
            c("https://github.com/o/r/blob/main/src/lib.rs"),
            "web/github-com/o-r/src"
        );
        assert_eq!(
            c("https://github.com/o/r/blob/main/README.md"),
            "web/github-com/o-r"
        );
        assert_eq!(
            c("https://github.com/o/r/wiki/Home"),
            "web/github-com/o-r/wiki"
        );
    }

    #[test]
    fn requester_allow_list() {
        assert!(validate_requester("pheonix@desktop").is_ok());
        for bad in ["", "a b", "x\ny", "<script>", &"a".repeat(65)] {
            assert!(validate_requester(bad).is_err(), "{bad}");
        }
    }
}
