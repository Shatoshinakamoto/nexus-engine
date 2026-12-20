//! File: crates/nexus-sitelearn/src/config.rs
//!
//! Purpose: `sitelearn.json`, every limit of site learning, with safe defaults and hard ceilings
//! that a config file cannot raise. Documented key by key in docs/configuration/sitelearn-json.md.
//!
//! Inputs: the owner's config file (trusted operator input, still validated: CWE-20).
//! Outputs: a checked [`SiteLearnConfig`].
//!
//! Security controls:
//! - Deny by default: `enabled` is false until the owner turns it on.
//! - CWE-400 / CWE-770: every count, size, delay and rate has a floor or ceiling enforced by
//!   [`SiteLearnConfig::validate`]; values outside them are refused (`bad_config`), not clamped
//!   silently, so the owner sees the mistake.
//! - robots.txt is always honoured: there is deliberately no key to turn it off.
//! - `insecure_allow_private_hosts` is the only way to reach a private address; it takes exact
//!   host names only (no wildcards) and is labelled INSECURE — DEV ONLY (tests, own intranet).
//!
//! Dependencies: serde, serde_json.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::SiteLearnError;

/// Fixed User-Agent product token. Sites can address it in robots.txt (`User-agent: NEXUS-SiteLearn`).
pub const USER_AGENT_TOKEN: &str = "NEXUS-SiteLearn";
/// Full User-Agent header value.
pub const USER_AGENT: &str =
    "NEXUS-SiteLearn/0.1 (user-requested site learning; honours robots.txt)";

/// Hard ceilings (a config file can lower limits, never raise them past these).
pub mod ceiling {
    /// Most pages learned from one site.
    pub const MAX_PAGES_PER_SITE: u32 = 20_000;
    /// Deepest link depth from the seed.
    pub const MAX_DEPTH: u32 = 10;
    /// Largest page body read, bytes.
    pub const MAX_PAGE_BYTES: u64 = 10 * 1024 * 1024;
    /// Most pages per hour across all sites.
    pub const MAX_PAGES_PER_HOUR: u32 = 3_600;
    /// Most bytes per hour across all sites.
    pub const MAX_BYTES_PER_HOUR: u64 = 2 * 1024 * 1024 * 1024;
    /// Smallest per-host gap between requests, ms (one request per second at most).
    pub const MIN_HOST_DELAY_MS: u64 = 1_000;
    /// Longest Crawl-delay honoured, ms; a longer one pauses the site (`crawl_delay_too_long`).
    pub const MAX_CRAWL_DELAY_MS: u64 = 3_600_000;
    /// Longest refresh window, days.
    pub const MAX_REFRESH_DAYS: u32 = 365;
    /// Most active (crawling or idle) sites.
    pub const MAX_SITES: u32 = 1_000;
    /// Longest request timeout, seconds.
    pub const MAX_TIMEOUT_SECS: u64 = 120;
    /// Largest office file / PDF / e-book read (NTI-71), bytes: the converter's own input cap.
    pub const MAX_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;
}

/// `sitelearn.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct SiteLearnConfig {
    /// Master switch (default off). When off, requests are refused (`disabled`) and the
    /// background updater does nothing.
    pub enabled: bool,
    /// Default refresh window in days: a site learned less than this long ago is not learned
    /// again on request, and the background updater refreshes it once the window ends. Default 30.
    pub refresh_days: u32,
    /// Per-category refresh windows (category prefix -> days), e.g. `{"web/github-com": 7}`.
    /// The longest matching prefix wins.
    pub category_refresh_days: BTreeMap<String, u32>,
    /// Refresh learned sites automatically when their window ends (default true).
    pub auto_refresh: bool,
    /// Pages per site (default 300).
    pub max_pages_per_site: u32,
    /// Link depth from the seed (default 3).
    pub max_depth: u32,
    /// Page body cap in bytes (default 2 MiB).
    pub max_page_bytes: u64,
    /// Minimum gap between two requests to one host, ms (default 5000). A larger robots.txt
    /// Crawl-delay wins.
    pub min_host_delay_ms: u64,
    /// Pages fetched per background tick, all sites together (default 6). With the default tick
    /// of 60 s this spreads a crawl over time instead of downloading it all at once.
    pub pages_per_tick: u32,
    /// Seconds between background ticks (default 60, 5..=3600).
    pub tick_secs: u64,
    /// Global page budget per hour (default 240).
    pub max_pages_per_hour: u32,
    /// Global byte budget per hour (default 100 MiB). Protects the user's own connection.
    pub max_bytes_per_hour: u64,
    /// Learn requests one requester may make per day (default 20).
    pub requests_per_user_per_day: u32,
    /// Most sites kept in the ledger (default 100).
    pub max_sites: u32,
    /// Request timeout, seconds (default 20).
    pub timeout_secs: u64,
    /// Only `https://` links (default true). Turning it off allows plain `http://`.
    pub https_only: bool,
    /// Allowed ports (default [443] with https_only, [80, 443] otherwise when left empty).
    pub allowed_ports: Vec<u16>,
    /// If non-empty, only these hosts (exact, or `.example.org` for the domain and its subdomains).
    pub allow_hosts: Vec<String>,
    /// Hosts never fetched (same syntax). Added to the built-in deny list.
    pub deny_hosts: Vec<String>,
    /// INSECURE — DEV ONLY: exact host names that may resolve to private/loopback addresses
    /// (tests, the owner's own intranet). Empty by default.
    pub insecure_allow_private_hosts: Vec<String>,
    /// Extra trusted root CA certificate (PEM file) for TLS, e.g. a company proxy. Adds a root;
    /// never disables certificate checks.
    pub extra_root_ca_file: Option<String>,
    /// Go through the system HTTP(S) proxy (default false). When on, the proxy resolves the host
    /// again, so the DNS pinning below does not apply (documented risk).
    pub use_system_proxy: bool,
    /// Read the site's sitemaps (robots.txt `Sitemap:` lines, else `/sitemap.xml`) to seed the
    /// crawl and to skip unchanged pages by `<lastmod>` on refresh (default true).
    pub use_sitemaps: bool,
    /// Sitemap files read per site per generation (default 10, 0..=50).
    pub max_sitemaps_per_site: u32,
    /// Target passage size in characters; long pages become several heading-aware passages
    /// (default 4000, 500..=64000).
    pub chunk_chars: u32,
    /// Pages fetched per day for the sites one requester asked for (default 2000).
    pub pages_per_user_per_day: u32,
    /// Hex Ed25519 public keys whose signed site bundles may be imported (SL-7). Empty = import nothing.
    /// SECURITY: allow-list of publishers (deny by default, NIST SI-7 / CWE-345).
    pub trusted_bundle_keys: Vec<String>,
    /// Catdb database that site bundles received over the swarm (`share_sites`, SL-7b) are imported into. `None`
    /// (default) = received bundles are not imported. Only bundles from `trusted_bundle_keys` are ever imported.
    pub swarm_import_catdb: Option<String>,
    /// NTI-71: also learn office files, PDFs and e-books the crawl links to (default true). Takes effect only when
    /// a converter is installed (the isolated `nexus-docconv` helper; Linux x86_64 today). Off = those links are
    /// skipped as before.
    pub learn_documents: bool,
    /// NTI-71: largest document read, bytes (default 16 MiB, 1024..=32 MiB).
    pub max_document_bytes: u64,
    /// NTI-11: lets a learn request ask for "render JavaScript" (default false). On, and with a renderer installed
    /// (the `nexus-render` helper and a browser, see `render.rs`), each HTML page of such a site is also rendered in a
    /// throw-away headless browser that may reach only the site's own host and may only read (GET). Off = such
    /// requests are refused with `render_disabled`.
    /// SECURITY: off by default because rendering runs the site's own scripts in a sandboxed browser (more attack
    /// surface than reading HTML); the operator opts in (NIST CM-7, least functionality).
    pub render_javascript: bool,
    /// NXDB-53: where learned pages go: `catdb` (default: `<dir>/<name>.catdb`) or `nxdb` (an NXDB store folder
    /// `<dir>/<name>.nxdb`, created empty on first use). Site bundles and `.dbrt` export stay catdb-only.
    pub sink: String,
}

impl Default for SiteLearnConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            refresh_days: 30,
            category_refresh_days: BTreeMap::new(),
            auto_refresh: true,
            max_pages_per_site: 300,
            max_depth: 3,
            max_page_bytes: 2 * 1024 * 1024,
            min_host_delay_ms: 5_000,
            pages_per_tick: 6,
            tick_secs: 60,
            max_pages_per_hour: 240,
            max_bytes_per_hour: 100 * 1024 * 1024,
            requests_per_user_per_day: 20,
            max_sites: 100,
            timeout_secs: 20,
            https_only: true,
            allowed_ports: Vec::new(),
            allow_hosts: Vec::new(),
            deny_hosts: Vec::new(),
            insecure_allow_private_hosts: Vec::new(),
            extra_root_ca_file: None,
            use_system_proxy: false,
            use_sitemaps: true,
            max_sitemaps_per_site: 10,
            chunk_chars: 4000,
            pages_per_user_per_day: 2000,
            trusted_bundle_keys: Vec::new(),
            swarm_import_catdb: None,
            learn_documents: true,
            render_javascript: false,
            max_document_bytes: 16 * 1024 * 1024,
            sink: "catdb".into(),
        }
    }
}

impl SiteLearnConfig {
    /// Loads and validates a config file; a missing file gives the defaults (disabled).
    ///
    /// Errors: `io` (unreadable or larger than 64 KiB), `bad_config` (not valid JSON, unknown key,
    /// or a value outside its range).
    pub fn load(path: &Path) -> Result<Self, SiteLearnError> {
        match std::fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(SiteLearnError("io")),
            // SECURITY: config size cap before reading (CWE-400).
            Ok(m) if m.len() > 64 * 1024 => return Err(SiteLearnError("io")),
            Ok(_) => {}
        }
        let raw = std::fs::read_to_string(path).map_err(|_| SiteLearnError("io"))?;
        let cfg: Self = serde_json::from_str(&raw).map_err(|_| SiteLearnError("bad_config"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Checks every value against its floor and ceiling.
    ///
    /// Security: refusing (not clamping) out-of-range values keeps the hard ceilings in
    /// [`ceiling`] real (CWE-400, CWE-770).
    pub fn validate(&self) -> Result<(), SiteLearnError> {
        let bad = Err(SiteLearnError("bad_config"));
        let in_days = |d: u32| (1..=ceiling::MAX_REFRESH_DAYS).contains(&d);
        if !in_days(self.refresh_days) || !self.category_refresh_days.values().all(|d| in_days(*d))
        {
            return bad;
        }
        if self.category_refresh_days.len() > 256
            || self
                .category_refresh_days
                .keys()
                .any(|k| nexus_catdb::parse_category(k).is_err())
        {
            return bad;
        }
        if !(1..=ceiling::MAX_PAGES_PER_SITE).contains(&self.max_pages_per_site)
            || self.max_depth > ceiling::MAX_DEPTH
            || !(1024..=ceiling::MAX_PAGE_BYTES).contains(&self.max_page_bytes)
            || self.min_host_delay_ms < ceiling::MIN_HOST_DELAY_MS
            || self.min_host_delay_ms > ceiling::MAX_CRAWL_DELAY_MS
            || !(1..=100).contains(&self.pages_per_tick)
            || !(5..=3600).contains(&self.tick_secs)
            || !(1..=ceiling::MAX_PAGES_PER_HOUR).contains(&self.max_pages_per_hour)
            || !(1024 * 1024..=ceiling::MAX_BYTES_PER_HOUR).contains(&self.max_bytes_per_hour)
            || !(1..=1000).contains(&self.requests_per_user_per_day)
            || !(1..=ceiling::MAX_SITES).contains(&self.max_sites)
            || !(1..=ceiling::MAX_TIMEOUT_SECS).contains(&self.timeout_secs)
            || self.max_sitemaps_per_site > 50
            || !(500..=64_000).contains(&self.chunk_chars)
            || !(1024..=ceiling::MAX_DOCUMENT_BYTES).contains(&self.max_document_bytes)
            || !(1..=100_000).contains(&self.pages_per_user_per_day)
            // SECURITY: keys must be exactly 64 lowercase/uppercase hex chars, at most 256 of them.
            || self.trusted_bundle_keys.len() > 256
            || self.trusted_bundle_keys.iter().any(|k| k.len() != 64 || !k.bytes().all(|b| b.is_ascii_hexdigit()))
            // SECURITY: the import target is a plain catdb name (no paths, CWE-22).
            || self.swarm_import_catdb.as_deref().is_some_and(|n| nexus_catdb::validate_db_name(n).is_err())
            // NXDB-53: the sink is one of the allow-listed kinds.
            || !crate::sink::SINKS.contains(&self.sink.as_str())
        {
            return bad;
        }
        if self.allowed_ports.len() > 16 || self.allowed_ports.contains(&0) {
            return bad;
        }
        for list in [
            &self.allow_hosts,
            &self.deny_hosts,
            &self.insecure_allow_private_hosts,
        ] {
            if list.len() > 512 || !list.iter().all(|h| crate::scope::valid_host_pattern(h)) {
                return bad;
            }
        }
        // SECURITY: private-address exceptions are exact names only, never a domain pattern
        // that a whole zone (or an attacker's subdomain) could match (CWE-918).
        if self
            .insecure_allow_private_hosts
            .iter()
            .any(|h| h.starts_with('.'))
        {
            return bad;
        }
        if let Some(f) = &self.extra_root_ca_file {
            if f.is_empty() || f.len() > 1024 {
                return bad;
            }
        }
        Ok(())
    }

    /// The ports a link may use.
    pub fn ports(&self) -> Vec<u16> {
        if !self.allowed_ports.is_empty() {
            return self.allowed_ports.clone();
        }
        if self.https_only {
            vec![443]
        } else {
            vec![80, 443]
        }
    }

    /// Refresh window for a category: the longest matching `category_refresh_days` prefix, else
    /// `refresh_days`.
    pub fn refresh_days_for(&self, category: &str) -> u32 {
        let mut best: Option<(usize, u32)> = None;
        for (prefix, days) in &self.category_refresh_days {
            let hit = category == prefix
                || (category.starts_with(prefix.as_str())
                    && category.as_bytes().get(prefix.len()) == Some(&b'/'));
            if hit && best.is_none_or(|(l, _)| prefix.len() > l) {
                best = Some((prefix.len(), *days));
            }
        }
        best.map(|(_, d)| d).unwrap_or(self.refresh_days)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_off() {
        let c = SiteLearnConfig::default();
        assert!(!c.enabled);
        c.validate().unwrap();
        assert_eq!(c.ports(), vec![443]);
    }

    #[test]
    fn ceilings_are_enforced() {
        let c = SiteLearnConfig {
            min_host_delay_ms: 10, // faster than one request per second per host
            ..SiteLearnConfig::default()
        };
        assert!(c.validate().is_err());
        let c = SiteLearnConfig {
            max_pages_per_site: ceiling::MAX_PAGES_PER_SITE + 1,
            ..SiteLearnConfig::default()
        };
        assert!(c.validate().is_err());
        let c = SiteLearnConfig {
            insecure_allow_private_hosts: vec![".corp.example".into()],
            ..SiteLearnConfig::default()
        };
        assert!(c.validate().is_err());
        let c = SiteLearnConfig {
            refresh_days: 0,
            ..SiteLearnConfig::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn category_refresh_uses_longest_prefix() {
        let mut c = SiteLearnConfig::default();
        c.category_refresh_days.insert("web".into(), 60);
        c.category_refresh_days.insert("web/github-com".into(), 7);
        assert_eq!(c.refresh_days_for("web/github-com/owner"), 7);
        assert_eq!(c.refresh_days_for("web/github-community"), 60);
        assert_eq!(c.refresh_days_for("docs"), 30);
    }

    #[test]
    fn unknown_keys_are_refused() {
        let r: Result<SiteLearnConfig, _> = serde_json::from_str(r#"{"respect_robots": false}"#);
        assert!(r.is_err(), "there is no key to turn robots.txt off");
    }
}
