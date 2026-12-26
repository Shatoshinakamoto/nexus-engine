//! File: crates/nexus-library/src/lib.rs
//!
//! Purpose: the NEXUS open library (Section A-8, rows KNOW-13..KNOW-23 in
//! `docs/roadmap/OPEN-LIBRARY-PLAN.md`). A person searches public book, paper, dataset and code sources by
//! keyword, sees each result's licence and what that licence allows (read, download, keep, share, train),
//! previews it, hand-picks items (or sets an automatic rule), downloads them politely with provenance, and
//! can teach them into a category database (catdb). Published public database servers can be queried
//! read-only.
//!
//! Inputs: search words and picks from the person (CLI, runtime routes, desktop); answers from public APIs
//! (untrusted); the terms registry `registry/open-library-terms-v1.json` (bundled, reviewed data).
//! Outputs: result lists, library folders with `item.json` provenance, catdb passages, query rows.
//!
//! Trust boundaries: every remote answer is untrusted text, parsed with bounded serde/regex-free code and
//! capped sizes. The person's own choices are trusted only after validation.
//!
//! Security controls:
//! - CWE-918 (SSRF): fetches go through `nexus_sitelearn::fetch` (public addresses only, connection pinned to
//!   the checked address, every redirect re-checked) and must stay on the source's listed hosts.
//! - robots.txt and the source's published pacing are honoured; where a source publishes no limit NEXUS uses
//!   its own conservative default (NIST SP 800-53 SC-5 good-neighbour behaviour).
//! - Licence gate fails closed (unknown, conflicting or no-derivatives licences never reach training; gated
//!   or restricted items are never downloaded) — OWASP ASVS V1.4 access control on data use.
//! - CWE-400: result, byte, row and time caps; gzip decode capped (zip-bomb guard, CWE-409).
//! - CWE-22: library paths are built from hashed or slug-checked names only, never from remote file names.
//! - CWE-89: public SQL only through `public_sql` (lexical read-only gate, READ ONLY transaction, LIMIT).
//!
//! Dependencies: nexus-sitelearn (fetch, robots, SSRF guard), nexus-catdb (teaching), serde/serde_json,
//! sha2/hex (FIPS 180-4 content addresses), url, flate2 (gzip), optional mysql (public SQL). All already in
//! Cargo.lock; no new download (NIST SP 800-161).

#![forbid(unsafe_code)]

pub mod auto;
pub mod client;
pub mod connectors;
pub mod learn;
pub mod licence;
#[cfg(feature = "public-sql")]
pub mod public_sql;
pub mod sql_gate;
pub mod store;
pub mod terms;
mod text;

use serde::{Deserialize, Serialize};

/// A fixed, display-safe error code (never carries remote text, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LibraryError(pub &'static str);

impl std::fmt::Display for LibraryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for LibraryError {}

/// Result alias.
pub type Result<T> = std::result::Result<T, LibraryError>;

/// Longest title kept from a remote answer.
pub const MAX_TITLE_CHARS: usize = 300;
/// Longest summary kept from a remote answer.
pub const MAX_SUMMARY_CHARS: usize = 600;
/// Most results one search returns.
pub const MAX_RESULTS: usize = 100;
/// Most files listed for one item.
pub const MAX_FILES_PER_ITEM: usize = 200;

/// One downloadable file of an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    /// File name as the source shows it (display only; never used as a path).
    pub name: String,
    /// HTTPS link.
    pub url: String,
    /// Lower-case format label (`pdf`, `epub`, `txt`, `json`, `csv`, `parquet`, ...).
    pub format: String,
    /// Size in bytes when the source says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Checksum the source publishes, as `algo:hex` (`md5:..`, `sha1:..`, `sha256:..`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
}

/// One search result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// Terms-registry source id (`arxiv`, `zenodo`, ...).
    pub source: String,
    /// The source's own id for the item (`2210.15016v2`, `zenodo:123`, ...).
    pub id: String,
    /// Title.
    pub title: String,
    /// Authors or owner.
    #[serde(default)]
    pub authors: Vec<String>,
    /// Year, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub year: Option<i32>,
    /// `book`, `paper`, `dataset`, `repository`, `article` or `text`.
    pub kind: String,
    /// Human page for the item (HTTPS).
    pub landing_url: String,
    /// Short summary (capped).
    #[serde(default)]
    pub summary: String,
    /// The licence exactly as the source gave it (capped), or empty.
    #[serde(default)]
    pub licence_raw: String,
    /// Files, when the search answer lists them (otherwise filled by a preview).
    #[serde(default)]
    pub files: Vec<FileRef>,
    /// Source flags that limit use: `gated`, `restricted`, `embargoed`, `not-open-access`.
    #[serde(default)]
    pub flags: Vec<String>,
}

/// Current time in seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The bundled terms registry text.
pub const BUNDLED_TERMS: &str = include_str!("../../../registry/open-library-terms-v1.json");
