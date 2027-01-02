//! File: crates/nexus-sitelearn/src/lib.rs
//!
//! Security references in this file: OWASP LLM01, CWE-918, CWE-400, CWE-770, CWE-522, CWE-312, CWE-89, CWE-20 (cited in the comments below).
//!
//! Purpose: `nexus-sitelearn`, the opt-in **site learning** engine. A user says "learn this site"
//! (for example a GitHub repository link); NEXUS crawls that site slowly and politely in the
//! background and teaches every page into a category database (`nexus-catdb`, the native store
//! next to a `.dbrt` model), so later chats get routed context from it without reading the web
//! again. Design: docs/features/site-learning.md.
//!
//! Modules:
//! - [`config`]: `sitelearn.json` (all limits, with safe defaults and hard ceilings).
//! - [`scope`]: URL checks: scheme/port/host allow- and deny-lists, the site's scope (same host,
//!   under the seed path), paths never worth crawling (GitHub commit pages, archives, binaries).
//! - [`net`]: DNS resolution with the public-address check (SSRF guard).
//! - [`robots`]: robots.txt parser (groups, Allow/Disallow longest match, `*`/`$`, Crawl-delay).
//! - [`extract`]: HTML to text, title, links, `noindex`/`nofollow`.
//! - [`chunk`]: heading-aware passages for long pages.
//! - [`sitemap`]: sitemaps.org XML / text sitemaps (seed links, `<lastmod>`).
//! - [`scrub`]: removes credential-looking strings before anything is stored.
//! - [`ledger`]: SQLite ledger of sites, crawl frontier, pages (provenance), hosts, requests, usage.
//! - [`fetch`]: the HTTP fetcher (pinned address, manual redirects, size/time caps, conditional GET).
//! - [`learner`]: requests (per-site window, per-user quota), the background `tick`, refreshes.
//! - [`render`]: NTI-11 "render JavaScript": the renderer hook and the `nexus-render` helper runner.
//!
//! Trust boundaries: the link and the requester label come from the user (validated); everything
//! a site sends (robots.txt, headers, HTML) is untrusted data. It is stored as reference text and
//! never treated as instructions (OWASP LLM01); catdb labels it that way in chat context.
//!
//! Security controls (details per module): CWE-918, CWE-400, CWE-770, CWE-522/CWE-312, CWE-89,
//! CWE-20, CWE-209 (fixed error codes), CWE-1333 (linear regex), NIST SC-7 (boundary protection),
//! NIST AU-3 (provenance per page). Following these controls does not by itself make a system
//! compliant with any standard; that needs assessment.
//!
//! Dependencies: nexus-catdb, rusqlite, reqwest (rustls), tokio, url, regex, sha2, hex, serde,
//! serde_json, clap. All already in Cargo.lock.

pub mod bundle;
// NTI-71: the heading-aware chunker moved to nexus-catdb (documents use it too); same path kept here.
pub use nexus_catdb::chunk;
/// NTI-131 / NXDB-50/60 step 3: code-intelligence ingest (clone-to-temp, language/license
/// classification, catdb teaching, guaranteed temp cleanup) and the jailed "really ran"
/// binary gate. See docs/features/code-learning.md.
pub mod code_learn;
pub mod config;
pub mod extract;
pub mod fetch;
pub mod github;
pub mod intent;
pub mod learner;
pub mod ledger;
pub mod mcp;
pub mod net;
pub mod render;
pub mod robots;
pub mod scope;
pub mod scrub;
/// NXDB-53: where learned pages go (catdb database or NXDB store).
pub mod sink;
pub mod sitemap;
/// Owner-only file ACLs on Windows for the signing key (the Unix side uses mode 0600).
#[cfg(windows)]
mod winacl;

pub use config::SiteLearnConfig;
pub use learner::{LearnRequest, RequestOutcome, SiteLearner, TickReport};

/// A site-learning failure, as one fixed code (never text from a site or from SQLite, CWE-209).
///
/// Codes: `bad_url`, `url_credentials`, `scheme_not_allowed`, `port_not_allowed`, `host_denied`,
/// `host_not_allowed`, `private_address`, `dns_failed`, `bad_requester`, `bad_category`,
/// `bad_config`, `quota_exceeded`, `too_many_sites`, `not_found`, `robots_disallowed`,
/// `fetch_failed`, `too_large`, `timeout`, `bad_content_type`, `redirect_loop`,
/// `redirect_out_of_scope`, `http_status`, `store`, `io`, `catdb`, `render_disabled`,
/// `render_unavailable` (NTI-11), `link_secret` (a link that carries a token, a key, a session or a signature).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteLearnError(pub &'static str);

impl std::fmt::Display for SiteLearnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sitelearn: {}", self.0)
    }
}

impl std::error::Error for SiteLearnError {}

impl From<nexus_catdb::CatDbError> for SiteLearnError {
    fn from(e: nexus_catdb::CatDbError) -> Self {
        // Keep catdb's own fixed URL codes; everything else is reported as `catdb`.
        match e.0 {
            "bad_url" => SiteLearnError("bad_url"),
            "url_credentials" => SiteLearnError("url_credentials"),
            "bad_category" | "category_too_deep" => SiteLearnError("bad_category"),
            _ => SiteLearnError("catdb"),
        }
    }
}

/// Milliseconds since the Unix epoch (wall clock; ledger timestamps).
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// One day in milliseconds.
pub const DAY_MS: i64 = 86_400_000;
