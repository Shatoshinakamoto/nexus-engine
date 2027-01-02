//! File: crates/nexus-sitelearn/src/ledger.rs
//!
//! Purpose: the site-learning ledger, one SQLite file next to the catdb databases
//! (`<models_dir>/.nexus-catdb/sitelearn.ledger`). It is the memory that makes learning polite and
//! idempotent across restarts:
//! - `site`: every learned site, its scope, target catdb + category, who asked, when it was last
//!   learned, its refresh window and the next refresh time (the "once a month" rule lives here).
//! - `frontier`: the crawl queue per site (one row per normalised link; dedupe by key).
//! - `page`: provenance per learned page: link, final link after redirects, fetch time, HTTP status,
//!   validators (ETag / Last-Modified for cheap refreshes), content hash, catdb passage id,
//!   number of redacted secrets, requester, refresh generation.
//! - `host`: per-host politeness: next allowed request time, Crawl-delay, cached robots.txt,
//!   back-off after errors / 429.
//! - `request`: audit trail of learn requests (per-user daily quota).
//! - `usage`: global pages and bytes per hour (the "don't flood my connection" budget).
//!
//! Inputs: values from `learner` (already validated). Outputs: rows.
//!
//! Security controls:
//! - CWE-89: bound parameters only.
//! - CWE-732 / CWE-59: file created owner-only (0600 on Unix); a symlink path is refused.
//! - NIST AU-3 / AU-12: provenance and request audit rows (who, what, when, outcome).
//! - CWE-400: robots.txt text stored capped; frontier size per site capped by the learner.
//! - `PRAGMA trusted_schema=OFF`, `secure_delete=ON`, foreign keys on.
//!
//! Dependencies: rusqlite, serde.

use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::SiteLearnError;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS site(
  id INTEGER PRIMARY KEY,
  site_key TEXT NOT NULL UNIQUE,
  seed_url TEXT NOT NULL,
  scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, prefix TEXT NOT NULL,
  whole_host INTEGER NOT NULL,
  catdb TEXT NOT NULL, category TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_requested_at INTEGER NOT NULL,
  last_started_at INTEGER, last_completed_at INTEGER,
  refresh_days INTEGER NOT NULL, next_refresh_at INTEGER,
  auto_refresh INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL,
  max_pages INTEGER NOT NULL, max_depth INTEGER NOT NULL,
  generation INTEGER NOT NULL DEFAULT 0,
  pages_learned INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  last_served INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS frontier(
  site INTEGER NOT NULL REFERENCES site(id) ON DELETE CASCADE,
  url_key TEXT NOT NULL, url TEXT NOT NULL, depth INTEGER NOT NULL,
  state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT,
  discovered_at INTEGER NOT NULL, generation INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'page', lastmod INTEGER,
  PRIMARY KEY(site, url_key));
CREATE INDEX IF NOT EXISTS frontier_queue ON frontier(site, state, depth, discovered_at);
CREATE TABLE IF NOT EXISTS page(
  site INTEGER NOT NULL REFERENCES site(id) ON DELETE CASCADE,
  url_key TEXT NOT NULL, url TEXT NOT NULL, final_url TEXT NOT NULL, title TEXT NOT NULL,
  fetched_at INTEGER NOT NULL, http_status INTEGER NOT NULL,
  etag TEXT, last_modified TEXT, content_sha256 TEXT NOT NULL,
  passage_id INTEGER, redactions INTEGER NOT NULL, bytes INTEGER NOT NULL,
  requested_by TEXT NOT NULL, generation INTEGER NOT NULL,
  passage_ids TEXT,
  PRIMARY KEY(site, url_key));
CREATE TABLE IF NOT EXISTS host(
  host_key TEXT PRIMARY KEY,
  next_at INTEGER NOT NULL DEFAULT 0,
  crawl_delay_ms INTEGER,
  robots TEXT, robots_state TEXT, robots_fetched_at INTEGER,
  backoff_ms INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS request(
  id INTEGER PRIMARY KEY, at INTEGER NOT NULL, requested_by TEXT NOT NULL,
  url TEXT NOT NULL, site INTEGER, outcome TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS request_user ON request(requested_by, at);
CREATE TABLE IF NOT EXISTS usage(hour INTEGER PRIMARY KEY, pages INTEGER NOT NULL, bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS user_usage(day INTEGER NOT NULL, who TEXT NOT NULL, pages INTEGER NOT NULL, PRIMARY KEY(day, who));
CREATE TABLE IF NOT EXISTS change(
  id INTEGER PRIMARY KEY, site INTEGER NOT NULL REFERENCES site(id) ON DELETE CASCADE,
  generation INTEGER NOT NULL, at INTEGER NOT NULL, url TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS change_site ON change(site, generation);
";

/// Kind label in `meta`.
pub const KIND: &str = "sitelearn-ledger-v1";

/// One site row, as shown by `status` / the desktop.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SiteRow {
    pub id: i64,
    pub seed_url: String,
    pub scope: String,
    pub catdb: String,
    pub category: String,
    pub requested_by: String,
    pub created_at: i64,
    pub last_requested_at: i64,
    pub last_started_at: Option<i64>,
    pub last_completed_at: Option<i64>,
    pub refresh_days: i64,
    pub next_refresh_at: Option<i64>,
    pub auto_refresh: bool,
    /// `crawling`, `idle`, `failed` (finished with nothing learned), `paused`, `blocked`.
    pub status: String,
    pub max_pages: i64,
    pub max_depth: i64,
    pub generation: i64,
    pub pages_learned: i64,
    pub queued: i64,
    pub last_error: Option<String>,
    /// Publisher key (hex) when the site came from a signed bundle (SL-7); None = crawled here.
    pub origin: Option<String>,
    /// NTI-11: pages of this site are also rendered with JavaScript (headless browser through `nexus-render`).
    pub render_js: bool,
}

/// One queued link.
#[derive(Debug, Clone, PartialEq)]
pub struct QueuedLink {
    pub url_key: String,
    pub url: String,
    pub depth: i64,
    pub attempts: i64,
    /// `page` or `sitemap`.
    pub kind: String,
    /// `<lastmod>` from a sitemap, ms.
    pub lastmod: Option<i64>,
}

/// Per-host politeness state.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HostRow {
    pub next_at: i64,
    pub crawl_delay_ms: Option<i64>,
    pub robots: Option<String>,
    /// `ok`, `none` (4xx: allow all), `unreachable` (disallow all until retried).
    pub robots_state: Option<String>,
    pub robots_fetched_at: Option<i64>,
    pub backoff_ms: i64,
    pub errors: i64,
}

/// Provenance of one learned page.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PageRow {
    pub url: String,
    pub final_url: String,
    pub title: String,
    pub fetched_at: i64,
    pub http_status: i64,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub content_sha256: String,
    pub passage_id: Option<i64>,
    pub redactions: i64,
    pub bytes: i64,
    pub requested_by: String,
    pub generation: i64,
    /// Every catdb passage of this page (one per chunk; the first is `passage_id`).
    pub passage_ids: Vec<i64>,
}

/// Change counts of one generation (refresh summary).
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct ChangeSummary {
    pub generation: i64,
    pub new: i64,
    pub changed: i64,
    pub removed: i64,
}

/// One recorded change.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ChangeRow {
    pub generation: i64,
    pub at: i64,
    pub url: String,
    /// `new`, `changed`, `removed`.
    pub kind: String,
    pub title: String,
}

/// New site values.
pub struct NewSite<'a> {
    pub site_key: &'a str,
    pub seed_url: &'a str,
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub prefix: &'a str,
    pub whole_host: bool,
    pub catdb: &'a str,
    pub category: &'a str,
    pub requested_by: &'a str,
    pub refresh_days: u32,
    pub auto_refresh: bool,
    pub max_pages: u32,
    pub max_depth: u32,
    /// NTI-11: render this site's pages with JavaScript.
    pub render_js: bool,
}

/// The ledger.
pub struct Ledger {
    con: Connection,
    path: PathBuf,
}

fn sq(_: rusqlite::Error) -> SiteLearnError {
    SiteLearnError("store")
}

impl Ledger {
    /// Opens (creating 0600 when missing) a ledger file. `:memory:` is accepted for tests.
    ///
    /// Errors: `io` (symlink or not a file), `store`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SiteLearnError> {
        let path = path.as_ref().to_path_buf();
        if path.as_os_str() != ":memory:" {
            if let Ok(m) = std::fs::symlink_metadata(&path) {
                // SECURITY: no symlinks, no directories (CWE-59).
                if !m.file_type().is_file() {
                    return Err(SiteLearnError("io"));
                }
            } else {
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    // SECURITY: owner-only ledger (who asked for what is private, CWE-732).
                    o.mode(0o600);
                }
                o.open(&path).map_err(|_| SiteLearnError("io"))?;
            }
        }
        let con = Connection::open(&path).map_err(sq)?;
        con.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;",
        )
        .map_err(sq)?;
        con.execute_batch(SCHEMA).map_err(sq)?;
        migrate(&con)?;
        let kind: Option<String> = con
            .query_row("SELECT value FROM meta WHERE key='kind'", [], |r| r.get(0))
            .optional()
            .map_err(sq)?;
        match kind.as_deref() {
            None => {
                con.execute(
                    "INSERT INTO meta(key, value) VALUES ('kind', ?1)",
                    params![KIND],
                )
                .map_err(sq)?;
            }
            Some(KIND) => {}
            Some(_) => return Err(SiteLearnError("store")),
        }
        Ok(Self { con, path })
    }

    /// Ledger file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    // ----- sites -----

    /// Site id for a scope key.
    pub fn site_id(&self, site_key: &str) -> Result<Option<i64>, SiteLearnError> {
        self.con
            .query_row(
                "SELECT id FROM site WHERE site_key=?1",
                params![site_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)
    }

    /// Number of sites.
    pub fn site_count(&self) -> Result<i64, SiteLearnError> {
        self.con
            .query_row("SELECT COUNT(*) FROM site", [], |r| r.get(0))
            .map_err(sq)
    }

    /// Inserts a site in state `crawling` and queues its seed at depth 0.
    pub fn insert_site(
        &mut self,
        s: &NewSite<'_>,
        seed_key: &str,
        now: i64,
    ) -> Result<i64, SiteLearnError> {
        let tx = self.con.transaction().map_err(sq)?;
        tx.execute(
            "INSERT INTO site(site_key, seed_url, scheme, host, port, prefix, whole_host, catdb, category, requested_by, \
             created_at, last_requested_at, last_started_at, refresh_days, auto_refresh, status, max_pages, max_depth, generation, \
             render_js) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11,?11,?12,?13,'crawling',?14,?15,1,?16)",
            params![
                s.site_key, s.seed_url, s.scheme, s.host, s.port, s.prefix, s.whole_host, s.catdb, s.category,
                s.requested_by, now, s.refresh_days, s.auto_refresh, s.max_pages, s.max_depth, s.render_js
            ],
        )
        .map_err(sq)?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO frontier(site, url_key, url, depth, state, discovered_at, generation) VALUES (?1,?2,?3,0,'queued',?4,1)",
            params![id, seed_key, s.seed_url, now],
        )
        .map_err(sq)?;
        tx.commit().map_err(sq)?;
        Ok(id)
    }

    /// Loads one site.
    pub fn site(&self, id: i64) -> Result<SiteRow, SiteLearnError> {
        self.sites_where("s.id = ?1", params![id])?
            .into_iter()
            .next()
            .ok_or(SiteLearnError("not_found"))
    }

    /// All sites, newest request first.
    pub fn sites(&self) -> Result<Vec<SiteRow>, SiteLearnError> {
        self.sites_where("1 = 1", params![])
    }

    fn sites_where(
        &self,
        cond: &'static str,
        p: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<SiteRow>, SiteLearnError> {
        // `cond` is one of the fixed strings above, never user input (CWE-89).
        // SECURITY: `cond` is a &'static str condition from this file; values are bound (CWE-89).
        let sql = format!(
            "SELECT s.id, s.seed_url, s.scheme || '://' || s.host || ':' || s.port || s.prefix, s.catdb, s.category, \
             s.requested_by, s.created_at, s.last_requested_at, s.last_started_at, s.last_completed_at, s.refresh_days, \
             s.next_refresh_at, s.auto_refresh, s.status, s.max_pages, s.max_depth, s.generation, s.pages_learned, \
             (SELECT COUNT(*) FROM frontier f WHERE f.site = s.id AND f.state = 'queued'), s.last_error, s.origin, s.render_js \
             FROM site s WHERE {cond} ORDER BY s.last_requested_at DESC, s.id DESC"
        );
        let mut st = self.con.prepare(&sql).map_err(sq)?;
        let rows = st
            .query_map(p, |r| {
                Ok(SiteRow {
                    id: r.get(0)?,
                    seed_url: r.get(1)?,
                    scope: r.get(2)?,
                    catdb: r.get(3)?,
                    category: r.get(4)?,
                    requested_by: r.get(5)?,
                    created_at: r.get(6)?,
                    last_requested_at: r.get(7)?,
                    last_started_at: r.get(8)?,
                    last_completed_at: r.get(9)?,
                    refresh_days: r.get(10)?,
                    next_refresh_at: r.get(11)?,
                    auto_refresh: r.get(12)?,
                    status: r.get(13)?,
                    max_pages: r.get(14)?,
                    max_depth: r.get(15)?,
                    generation: r.get(16)?,
                    pages_learned: r.get(17)?,
                    queued: r.get(18)?,
                    last_error: r.get(19)?,
                    origin: r.get(20)?,
                    render_js: r.get(21)?,
                })
            })
            .map_err(sq)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sq)
    }

    /// Site scope fields (scheme, host, port, prefix, whole_host).
    pub fn site_scope(
        &self,
        id: i64,
    ) -> Result<(String, String, u16, String, bool), SiteLearnError> {
        self.con
            .query_row(
                "SELECT scheme, host, port, prefix, whole_host FROM site WHERE id=?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(sq)
    }

    /// Records a repeated request (dedupe hit) on a site.
    pub fn touch_request(&self, id: i64, now: i64) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "UPDATE site SET last_requested_at=?2 WHERE id=?1",
                params![id, now],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Starts a new generation (refresh): every known link is queued again (skipped ones too:
    /// robots.txt or `noindex` may have changed; robots-disallowed links are re-checked locally,
    /// without a request); validators stay in `page`, so unchanged pages cost one conditional request.
    pub fn start_generation(&mut self, id: i64, now: i64) -> Result<i64, SiteLearnError> {
        let tx = self.con.transaction().map_err(sq)?;
        tx.execute(
            "UPDATE site SET generation = generation + 1, status='crawling', last_started_at=?2, last_error=NULL WHERE id=?1",
            params![id, now],
        )
        .map_err(sq)?;
        let generation: i64 = tx
            .query_row(
                "SELECT generation FROM site WHERE id=?1",
                params![id],
                |r| r.get(0),
            )
            .map_err(sq)?;
        tx.execute(
            "UPDATE frontier SET state='queued', attempts=0, last_error=NULL, generation=?2 WHERE site=?1",
            params![id, generation],
        )
        .map_err(sq)?;
        tx.commit().map_err(sq)?;
        Ok(generation)
    }

    /// Marks a site's crawl finished and schedules its next refresh. A crawl that learned nothing
    /// ends `failed` (not `idle`), so a broken first attempt does not lock the site for a whole
    /// window: a new request restarts it at once, and the updater retries it after one day
    /// (at most 3 generations, then it waits for a request).
    pub fn complete_site(&self, id: i64, now: i64) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "UPDATE site SET status = CASE WHEN pages_learned = 0 THEN 'failed' ELSE 'idle' END, last_completed_at=?2, \
                 next_refresh_at = CASE WHEN pages_learned = 0 THEN ?2 + 86400000 ELSE ?2 + refresh_days * 86400000 END WHERE id=?1",
                params![id, now],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Marks a site learned from an imported, signed bundle (SL-7): idle, completed at the
    /// publisher's `learned_at`, next refresh one window later. `origin` is the publisher key (hex),
    /// stored as last_error-free provenance in `origin`.
    pub fn finish_imported(
        &self,
        id: i64,
        learned_at: i64,
        origin: &str,
    ) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "UPDATE site SET status='idle', last_error=NULL, last_completed_at=?2, \
                 next_refresh_at = ?2 + refresh_days * 86400000, origin=?3 WHERE id=?1",
                params![id, learned_at, origin],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Sets status (and an optional fixed error code).
    pub fn set_site_status(
        &self,
        id: i64,
        status: &str,
        err: Option<&str>,
    ) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "UPDATE site SET status=?2, last_error=?3 WHERE id=?1",
                params![id, status, err],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Updates per-site settings.
    pub fn set_site_refresh(
        &self,
        id: i64,
        refresh_days: u32,
        auto_refresh: bool,
    ) -> Result<(), SiteLearnError> {
        let n = self
            .con
            .execute(
                "UPDATE site SET refresh_days=?2, auto_refresh=?3, \
                 next_refresh_at = CASE WHEN last_completed_at IS NULL THEN NULL ELSE last_completed_at + ?2 * 86400000 END WHERE id=?1",
                params![id, refresh_days, auto_refresh],
            )
            .map_err(sq)?;
        if n == 0 {
            return Err(SiteLearnError("not_found"));
        }
        Ok(())
    }

    /// Removes a site from the ledger (frontier and provenance rows go with it).
    pub fn delete_site(&self, id: i64) -> Result<Vec<(i64, String)>, SiteLearnError> {
        let ids = self.all_passages(id)?;
        let n = self
            .con
            .execute("DELETE FROM site WHERE id=?1", params![id])
            .map_err(sq)?;
        if n == 0 {
            return Err(SiteLearnError("not_found"));
        }
        Ok(ids)
    }

    /// Sites in `crawling`, least recently served first (round-robin fairness between sites).
    pub fn crawling_sites(&self) -> Result<Vec<i64>, SiteLearnError> {
        let mut st = self
            .con
            .prepare("SELECT id FROM site WHERE status='crawling' ORDER BY last_served ASC, id ASC")
            .map_err(sq)?;
        let v = st
            .query_map([], |r| r.get(0))
            .map_err(sq)?
            .collect::<Result<Vec<i64>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Idle sites whose refresh time has come (auto refresh on).
    pub fn due_refreshes(&self, now: i64) -> Result<Vec<i64>, SiteLearnError> {
        let mut st = self
            .con
            .prepare("SELECT id FROM site WHERE auto_refresh=1 AND next_refresh_at IS NOT NULL AND next_refresh_at <= ?1 \
                 AND (status='idle' OR (status='failed' AND generation < 3)) ORDER BY next_refresh_at")
            .map_err(sq)?;
        let v = st
            .query_map(params![now], |r| r.get(0))
            .map_err(sq)?
            .collect::<Result<Vec<i64>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Marks a site as served now (round-robin).
    pub fn served(&self, id: i64, now: i64) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "UPDATE site SET last_served=?2 WHERE id=?1",
                params![id, now],
            )
            .map_err(sq)?;
        Ok(())
    }

    // ----- frontier -----

    /// Next queued link of a site: shallowest first, then oldest (breadth first).
    pub fn next_queued(&self, site: i64) -> Result<Option<QueuedLink>, SiteLearnError> {
        self.con
            .query_row(
                "SELECT url_key, url, depth, attempts, kind, lastmod FROM frontier WHERE site=?1 AND state='queued' \
                 ORDER BY (kind = 'sitemap') DESC, depth, discovered_at, rowid LIMIT 1",
                params![site],
                |r| {
                    Ok(QueuedLink {
                        url_key: r.get(0)?,
                        url: r.get(1)?,
                        depth: r.get(2)?,
                        attempts: r.get(3)?,
                        kind: r.get(4)?,
                        lastmod: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(sq)
    }

    /// Adds a discovered link if unknown. Returns true when added.
    pub fn enqueue(
        &self,
        site: i64,
        url_key: &str,
        url: &str,
        depth: i64,
        now: i64,
        generation: i64,
    ) -> Result<bool, SiteLearnError> {
        let n = self
            .con
            .execute(
                "INSERT OR IGNORE INTO frontier(site, url_key, url, depth, state, discovered_at, generation) VALUES (?1,?2,?3,?4,'queued',?5,?6)",
                params![site, url_key, url, depth, now, generation],
            )
            .map_err(sq)?;
        Ok(n > 0)
    }

    /// Adds a link found in a sitemap (`kind` `page`) or a sitemap itself (`kind` `sitemap`), or
    /// refreshes the `lastmod` of a known one. Returns true when the row is new.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_kind(
        &self,
        site: i64,
        url_key: &str,
        url: &str,
        depth: i64,
        now: i64,
        generation: i64,
        kind: &str,
        lastmod: Option<i64>,
    ) -> Result<bool, SiteLearnError> {
        let n = self
            .con
            .execute(
                "INSERT OR IGNORE INTO frontier(site, url_key, url, depth, state, discovered_at, generation, kind, lastmod) \
                 VALUES (?1,?2,?3,?4,'queued',?5,?6,?7,?8)",
                params![site, url_key, url, depth, now, generation, kind, lastmod],
            )
            .map_err(sq)?;
        if n == 0 && lastmod.is_some() {
            self.con
                .execute(
                    "UPDATE frontier SET lastmod=?3, depth=MIN(depth, ?4) WHERE site=?1 AND url_key=?2",
                    params![site, url_key, lastmod, depth],
                )
                .map_err(sq)?;
        }
        Ok(n > 0)
    }

    /// Sitemap rows of a site (any state).
    pub fn sitemap_count(&self, site: i64) -> Result<i64, SiteLearnError> {
        self.con
            .query_row(
                "SELECT COUNT(*) FROM frontier WHERE site=?1 AND kind='sitemap'",
                params![site],
                |r| r.get(0),
            )
            .map_err(sq)
    }

    /// Number of frontier rows of a site (all states).
    pub fn frontier_size(&self, site: i64) -> Result<i64, SiteLearnError> {
        self.con
            .query_row(
                "SELECT COUNT(*) FROM frontier WHERE site=?1",
                params![site],
                |r| r.get(0),
            )
            .map_err(sq)
    }

    /// Sets a frontier row's state (`done`, `skipped`, `failed`, `queued`) and error code.
    pub fn mark(
        &self,
        site: i64,
        url_key: &str,
        state: &str,
        err: Option<&str>,
        bump_attempts: bool,
    ) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "UPDATE frontier SET state=?3, last_error=?4, attempts = attempts + ?5 WHERE site=?1 AND url_key=?2",
                params![site, url_key, state, err, bump_attempts as i64],
            )
            .map_err(sq)?;
        Ok(())
    }

    // ----- pages -----

    /// Provenance of a page, if learned before.
    pub fn page(&self, site: i64, url_key: &str) -> Result<Option<PageRow>, SiteLearnError> {
        self.con
            .query_row(
                "SELECT url, final_url, title, fetched_at, http_status, etag, last_modified, content_sha256, passage_id, redactions, bytes, requested_by, generation, passage_ids \
                 FROM page WHERE site=?1 AND url_key=?2",
                params![site, url_key],
                |r| {
                    Ok(PageRow {
                        url: r.get(0)?,
                        final_url: r.get(1)?,
                        title: r.get(2)?,
                        fetched_at: r.get(3)?,
                        http_status: r.get(4)?,
                        etag: r.get(5)?,
                        last_modified: r.get(6)?,
                        content_sha256: r.get(7)?,
                        passage_id: r.get(8)?,
                        redactions: r.get(9)?,
                        bytes: r.get(10)?,
                        requested_by: r.get(11)?,
                        generation: r.get(12)?,
                        passage_ids: parse_ids(r.get::<_, Option<String>>(13)?),
                    })
                },
            )
            .optional()
            .map_err(sq)
    }

    /// Pages of a site (provenance list), newest first.
    pub fn pages(&self, site: i64, limit: usize) -> Result<Vec<PageRow>, SiteLearnError> {
        let mut st = self
            .con
            .prepare(
                "SELECT url, final_url, title, fetched_at, http_status, etag, last_modified, content_sha256, passage_id, redactions, bytes, requested_by, generation, passage_ids \
                 FROM page WHERE site=?1 ORDER BY fetched_at DESC LIMIT ?2",
            )
            .map_err(sq)?;
        let v = st
            .query_map(params![site, limit.min(10_000) as i64], |r| {
                Ok(PageRow {
                    url: r.get(0)?,
                    final_url: r.get(1)?,
                    title: r.get(2)?,
                    fetched_at: r.get(3)?,
                    http_status: r.get(4)?,
                    etag: r.get(5)?,
                    last_modified: r.get(6)?,
                    content_sha256: r.get(7)?,
                    passage_id: r.get(8)?,
                    redactions: r.get(9)?,
                    bytes: r.get(10)?,
                    requested_by: r.get(11)?,
                    generation: r.get(12)?,
                    passage_ids: parse_ids(r.get::<_, Option<String>>(13)?),
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Writes a page's provenance and recounts the site's learned pages.
    pub fn upsert_page(&self, site: i64, url_key: &str, p: &PageRow) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "INSERT INTO page(site, url_key, url, final_url, title, fetched_at, http_status, etag, last_modified, content_sha256, passage_id, redactions, bytes, requested_by, generation, passage_ids) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16) \
                 ON CONFLICT(site, url_key) DO UPDATE SET url=excluded.url, final_url=excluded.final_url, title=excluded.title, fetched_at=excluded.fetched_at, \
                 http_status=excluded.http_status, etag=excluded.etag, last_modified=excluded.last_modified, content_sha256=excluded.content_sha256, \
                 passage_id=excluded.passage_id, redactions=excluded.redactions, bytes=excluded.bytes, requested_by=excluded.requested_by, generation=excluded.generation, \
                 passage_ids=excluded.passage_ids",
                params![
                    site, url_key, p.url, p.final_url, p.title, p.fetched_at, p.http_status, p.etag, p.last_modified,
                    p.content_sha256, p.passage_id, p.redactions, p.bytes, p.requested_by, p.generation,
                    serde_json::to_string(&p.passage_ids).unwrap_or_else(|_| "[]".into())
                ],
            )
            .map_err(sq)?;
        self.con
            .execute(
                "UPDATE site SET pages_learned = (SELECT COUNT(*) FROM page WHERE site=?1 AND passage_id IS NOT NULL) WHERE id=?1",
                params![site],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Count of pages learned (or re-validated as unchanged) in one refresh
    /// generation. Used for the per-refresh page cap.
    ///
    /// Security/correctness (SL-PC-6): the per-site `pages_learned` column counts
    /// learned pages across ALL generations, so a site that reached its lifetime
    /// `max_pages` on its first crawl would, on every later refresh, satisfy
    /// `pages_learned >= max_pages` immediately and drop the whole re-queued
    /// frontier as `page_cap` right after robots.txt — i.e. never refresh. The
    /// cap must instead bound pages processed in the CURRENT generation. A page
    /// row's `generation` is advanced to the site's current generation both when
    /// it is re-learned (`upsert_page`) and when it is revalidated unchanged
    /// (`page_current`), and only learned pages carry a `passage_id`, so this
    /// count is exactly "learned/kept pages this refresh so far".
    pub fn pages_in_generation(&self, site: i64, generation: i64) -> Result<i64, SiteLearnError> {
        self.con
            .query_row(
                "SELECT COUNT(*) FROM page WHERE site=?1 AND generation=?2 AND passage_id IS NOT NULL",
                params![site, generation],
                |r| r.get(0),
            )
            .map_err(sq)
    }

    /// Every passage number that a site's pages noted (all chunks of all pages), each with the page's link: a passage is
    /// the page's own only when it also came from that link ([`crate::sink::PageSink::forget`], CWE-639).
    pub fn all_passages(&self, site: i64) -> Result<Vec<(i64, String)>, SiteLearnError> {
        let mut st = self
            .con
            .prepare("SELECT passage_id, passage_ids, url FROM page WHERE site=?1")
            .map_err(sq)?;
        let rows = st
            .query_map(params![site], |r| {
                Ok((
                    r.get::<_, Option<i64>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(sq)?;
        let mut out = Vec::new();
        for row in rows {
            let (first, all, link) = row.map_err(sq)?;
            let mut ids = parse_ids(all);
            if ids.is_empty() {
                ids.extend(first);
            }
            out.extend(ids.into_iter().map(|id| (id, link.clone())));
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// Removes a page's provenance row (page gone or noindex) and recounts the site.
    pub fn remove_page(&self, site: i64, url_key: &str) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "DELETE FROM page WHERE site=?1 AND url_key=?2",
                params![site, url_key],
            )
            .map_err(sq)?;
        self.con
            .execute(
                "UPDATE site SET pages_learned = (SELECT COUNT(*) FROM page WHERE site=?1 AND passage_id IS NOT NULL) WHERE id=?1",
                params![site],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Records a change for the refresh summary (keeps the newest 10,000 per site).
    pub fn record_change(
        &self,
        site: i64,
        generation: i64,
        at: i64,
        url: &str,
        kind: &str,
        title: &str,
    ) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "INSERT INTO change(site, generation, at, url, kind, title) VALUES (?1,?2,?3,?4,?5,?6)",
                params![site, generation, at, url, kind, title],
            )
            .map_err(sq)?;
        self.con
            .execute(
                "DELETE FROM change WHERE site=?1 AND id <= (SELECT MAX(id) FROM change WHERE site=?1) - 10000",
                params![site],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Change counts of one generation.
    pub fn change_summary(
        &self,
        site: i64,
        generation: i64,
    ) -> Result<ChangeSummary, SiteLearnError> {
        let count = |k: &str| -> Result<i64, SiteLearnError> {
            self.con
                .query_row(
                    "SELECT COUNT(*) FROM change WHERE site=?1 AND generation=?2 AND kind=?3",
                    params![site, generation, k],
                    |r| r.get(0),
                )
                .map_err(sq)
        };
        Ok(ChangeSummary {
            generation,
            new: count("new")?,
            changed: count("changed")?,
            removed: count("removed")?,
        })
    }

    /// Recorded changes of a site, newest first (`generation` = only that one).
    pub fn changes(
        &self,
        site: i64,
        generation: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ChangeRow>, SiteLearnError> {
        let mut st = self
            .con
            .prepare(
                "SELECT generation, at, url, kind, title FROM change WHERE site=?1 AND (?2 IS NULL OR generation=?2) \
                 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(sq)?;
        let v = st
            .query_map(params![site, generation, limit.min(10_000) as i64], |r| {
                Ok(ChangeRow {
                    generation: r.get(0)?,
                    at: r.get(1)?,
                    url: r.get(2)?,
                    kind: r.get(3)?,
                    title: r.get(4)?,
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Pages fetched today (UTC day) for sites requested by `who`.
    pub fn user_pages_today(&self, who: &str, now: i64) -> Result<i64, SiteLearnError> {
        Ok(self
            .con
            .query_row(
                "SELECT pages FROM user_usage WHERE day=?1 AND who=?2",
                params![now / 86_400_000, who],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?
            .unwrap_or(0))
    }

    /// Adds pages to `who`'s daily usage.
    pub fn add_user_pages(&self, who: &str, now: i64, pages: i64) -> Result<(), SiteLearnError> {
        let day = now / 86_400_000;
        self.con
            .execute(
                "INSERT INTO user_usage(day, who, pages) VALUES (?1,?2,?3) ON CONFLICT(day, who) DO UPDATE SET pages=pages+?3",
                params![day, who, pages],
            )
            .map_err(sq)?;
        self.con
            .execute("DELETE FROM user_usage WHERE day < ?1", params![day - 30])
            .map_err(sq)?;
        Ok(())
    }

    /// Marks a page as current for `generation` without a request (sitemap `<lastmod>` older
    /// than our copy). The fetch time stays: nothing was fetched.
    pub fn page_current(
        &self,
        site: i64,
        url_key: &str,
        generation: i64,
    ) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "UPDATE page SET generation=?3 WHERE site=?1 AND url_key=?2",
                params![site, url_key, generation],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Marks a page as re-checked (304 Not Modified): new fetch time and generation only.
    pub fn page_unchanged(
        &self,
        site: i64,
        url_key: &str,
        now: i64,
        generation: i64,
    ) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "UPDATE page SET fetched_at=?3, generation=?4, http_status=304 WHERE site=?1 AND url_key=?2",
                params![site, url_key, now, generation],
            )
            .map_err(sq)?;
        Ok(())
    }

    // ----- hosts -----

    /// Host politeness row (default when unseen).
    pub fn host(&self, host_key: &str) -> Result<HostRow, SiteLearnError> {
        Ok(self
            .con
            .query_row(
                "SELECT next_at, crawl_delay_ms, robots, robots_state, robots_fetched_at, backoff_ms, errors FROM host WHERE host_key=?1",
                params![host_key],
                |r| {
                    Ok(HostRow {
                        next_at: r.get(0)?,
                        crawl_delay_ms: r.get(1)?,
                        robots: r.get(2)?,
                        robots_state: r.get(3)?,
                        robots_fetched_at: r.get(4)?,
                        backoff_ms: r.get(5)?,
                        errors: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(sq)?
            .unwrap_or_default())
    }

    /// Stores a host row.
    pub fn put_host(&self, host_key: &str, h: &HostRow) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "INSERT INTO host(host_key, next_at, crawl_delay_ms, robots, robots_state, robots_fetched_at, backoff_ms, errors) VALUES (?1,?2,?3,?4,?5,?6,?7,?8) \
                 ON CONFLICT(host_key) DO UPDATE SET next_at=excluded.next_at, crawl_delay_ms=excluded.crawl_delay_ms, robots=excluded.robots, \
                 robots_state=excluded.robots_state, robots_fetched_at=excluded.robots_fetched_at, backoff_ms=excluded.backoff_ms, errors=excluded.errors",
                params![host_key, h.next_at, h.crawl_delay_ms, h.robots, h.robots_state, h.robots_fetched_at, h.backoff_ms, h.errors],
            )
            .map_err(sq)?;
        Ok(())
    }

    // ----- requests and usage -----

    /// Learn requests by `who` since `since` (ms).
    pub fn requests_since(&self, who: &str, since: i64) -> Result<i64, SiteLearnError> {
        self.con
            .query_row(
                "SELECT COUNT(*) FROM request WHERE requested_by=?1 AND at>=?2",
                params![who, since],
                |r| r.get(0),
            )
            .map_err(sq)
    }

    /// Appends an audit row for a learn request (NIST AU-3).
    pub fn log_request(
        &self,
        at: i64,
        who: &str,
        url: &str,
        site: Option<i64>,
        outcome: &str,
    ) -> Result<(), SiteLearnError> {
        self.con
            .execute(
                "INSERT INTO request(at, requested_by, url, site, outcome) VALUES (?1,?2,?3,?4,?5)",
                params![at, who, url, site, outcome],
            )
            .map_err(sq)?;
        // Keep the audit table bounded: the newest 100k rows (CWE-400).
        self.con
            .execute(
                "DELETE FROM request WHERE id <= (SELECT MAX(id) FROM request) - 100000",
                [],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Pages and bytes used in the hour containing `now`.
    pub fn usage(&self, now: i64) -> Result<(i64, i64), SiteLearnError> {
        let hour = now / 3_600_000;
        Ok(self
            .con
            .query_row(
                "SELECT pages, bytes FROM usage WHERE hour=?1",
                params![hour],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sq)?
            .unwrap_or((0, 0)))
    }

    /// Adds to this hour's usage.
    pub fn add_usage(&self, now: i64, pages: i64, bytes: i64) -> Result<(), SiteLearnError> {
        let hour = now / 3_600_000;
        self.con
            .execute(
                "INSERT INTO usage(hour, pages, bytes) VALUES (?1,?2,?3) ON CONFLICT(hour) DO UPDATE SET pages=pages+?2, bytes=bytes+?3",
                params![hour, pages, bytes],
            )
            .map_err(sq)?;
        self.con
            .execute("DELETE FROM usage WHERE hour < ?1", params![hour - 24 * 30])
            .map_err(sq)?;
        Ok(())
    }
}

/// Parses a stored JSON id list (bad or missing = empty).
fn parse_ids(v: Option<String>) -> Vec<i64> {
    v.and_then(|s| serde_json::from_str::<Vec<i64>>(&s).ok())
        .unwrap_or_default()
}

/// Adds columns introduced after the first release to an existing ledger.
fn migrate(con: &Connection) -> Result<(), SiteLearnError> {
    let has = |table: &str, col: &str| -> Result<bool, SiteLearnError> {
        // `table` is a fixed name from this function, never input (CWE-89).
        let mut st = con
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(sq)?;
        let names = st
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(names.iter().any(|n| n == col))
    };
    for (table, col, ddl) in [
        (
            "frontier",
            "kind",
            "ALTER TABLE frontier ADD COLUMN kind TEXT NOT NULL DEFAULT 'page'",
        ),
        (
            "frontier",
            "lastmod",
            "ALTER TABLE frontier ADD COLUMN lastmod INTEGER",
        ),
        (
            "page",
            "passage_ids",
            "ALTER TABLE page ADD COLUMN passage_ids TEXT",
        ),
        // SL-7: publisher key of an imported bundle (NULL = crawled here).
        ("site", "origin", "ALTER TABLE site ADD COLUMN origin TEXT"),
        // NTI-11: per-site "render JavaScript" (0 = off, the behaviour of every older ledger).
        (
            "site",
            "render_js",
            "ALTER TABLE site ADD COLUMN render_js INTEGER NOT NULL DEFAULT 0",
        ),
    ] {
        if !has(table, col)? {
            con.execute_batch(ddl).map_err(sq)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A learned page row at a given generation (SL-PC-6 regression helper).
    fn learned(gen: i64) -> PageRow {
        PageRow {
            url: "https://ex.test/p".into(),
            final_url: "https://ex.test/p".into(),
            title: "P".into(),
            fetched_at: 1,
            http_status: 200,
            etag: None,
            last_modified: None,
            content_sha256: "x".into(),
            passage_id: Some(1),
            redactions: 0,
            bytes: 10,
            requested_by: "t".into(),
            generation: gen,
            passage_ids: vec![1],
        }
    }

    fn mem_site() -> (Ledger, i64) {
        let mut l = Ledger::open(":memory:").unwrap();
        let id = l
            .insert_site(
                &NewSite {
                    site_key: "web/ex-test",
                    seed_url: "https://ex.test/",
                    scheme: "https",
                    host: "ex.test",
                    port: 443,
                    prefix: "/",
                    whole_host: true,
                    catdb: "c",
                    category: "web/ex-test",
                    requested_by: "t",
                    refresh_days: 7,
                    auto_refresh: true,
                    max_pages: 2,
                    max_depth: 3,
                    render_js: false,
                },
                "k0",
                1,
            )
            .unwrap();
        (l, id)
    }

    // SL-PC-6: the per-refresh page cap must count pages of the CURRENT generation
    // only, not the cumulative lifetime `pages_learned`. Otherwise a site at its
    // lifetime cap can never refresh.
    #[test]
    fn pages_in_generation_is_per_generation_not_cumulative() {
        let (mut l, id) = mem_site();
        // Generation 1: learn two pages -> at the cap for this gen.
        l.upsert_page(id, "k1", &learned(1)).unwrap();
        l.upsert_page(id, "k2", &learned(1)).unwrap();
        assert_eq!(l.pages_in_generation(id, 1).unwrap(), 2);
        assert_eq!(l.pages_in_generation(id, 2).unwrap(), 0);
        // Cumulative count has reached the lifetime cap.
        assert_eq!(l.site(id).unwrap().pages_learned, 2);

        // Start a refresh (generation 2). Cumulative is still 2 (== max_pages),
        // which is exactly what used to wedge the refresh; but the current
        // generation starts empty, so the cap is NOT tripped.
        let gen = l.start_generation(id, 2).unwrap();
        assert_eq!(gen, 2);
        assert_eq!(l.pages_in_generation(id, 2).unwrap(), 0);

        // Revalidating an existing page advances it to gen 2 and counts once.
        l.page_current(id, "k1", 2).unwrap();
        assert_eq!(l.pages_in_generation(id, 2).unwrap(), 1);
        // Re-learning the second page also counts toward this generation.
        l.upsert_page(id, "k2", &learned(2)).unwrap();
        assert_eq!(l.pages_in_generation(id, 2).unwrap(), 2);
        // Gen 1 count is unchanged by later generations' bookkeeping expectations.
        assert_eq!(l.pages_in_generation(id, 1).unwrap(), 0);
    }
}
