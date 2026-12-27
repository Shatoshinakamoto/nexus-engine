//! File: crates/nexus-library/src/terms.rs
//!
//! Purpose: loads and checks the terms registry (`registry/open-library-terms-v1.json`, KNOW-13): for each
//! source, how NEXUS may reach it (official API, export, key needed), its terms page, the hosts it may contact,
//! its pacing, whether automatic mode may use it, and the licence assumed when an item names none. Also the
//! list of published public database servers (KNOW-20).
//!
//! Inputs: the bundled registry text, or a file the operator points to (same schema).
//! Outputs: [`TermsRegistry`].
//!
//! Security: the registry decides which hosts may be contacted (CWE-918 allow-list) and how fast (SC-5). It is
//! validated on load: HTTPS terms pages, bounded pacing (never faster than one call a second, never more than
//! 60 a minute), host names only (no paths, no ports), known access kinds and connectors. A bad registry fails
//! closed (nothing loads).

use serde::{Deserialize, Serialize};

use crate::{LibraryError, Result};

/// Pacing for one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rate {
    /// Least time between two calls to the source, in ms.
    pub min_interval_ms: u64,
    /// Most calls in any 60 s window.
    pub per_minute: u32,
    /// Only one call at a time.
    #[serde(default)]
    pub single_connection: bool,
}

/// Terms of one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceTerms {
    pub id: String,
    pub title: String,
    pub home: String,
    /// Connector id (`internet-archive`, `arxiv`, ...) or `none`.
    pub connector: String,
    /// `api`, `official-export`, `dump` or `key-needed`.
    pub access: String,
    #[serde(default)]
    pub search_endpoint: String,
    pub terms_url: String,
    /// Hosts NEXUS may contact for this source (sub-domains included).
    pub hosts: Vec<String>,
    pub rate: Rate,
    /// `published` (the source's own number) or `nexus-default`.
    pub rate_source: String,
    /// Automatic mode may use this source.
    pub automated: bool,
    /// Licence assumed when an item names none (`unknown` when nothing can be assumed).
    pub default_licence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_licence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_page_size: Option<u32>,
    pub notes: String,
    /// Date the terms were read (YYYY-MM-DD).
    pub checked: String,
}

/// One server address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlServer {
    pub host: String,
    pub port: u16,
}

/// A published public database service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSql {
    pub id: String,
    pub title: String,
    pub terms_url: String,
    /// `mysql` (MySQL or MariaDB protocol).
    pub engine: String,
    pub servers: Vec<SqlServer>,
    /// The public account name the service publishes.
    pub user: String,
    /// Allowed database names (a small anchored pattern of `[...]` classes and `{min,max}`; see `db_name_ok`).
    pub database_pattern: String,
    /// Automatic mode may query it.
    pub automated: bool,
    pub min_interval_ms: u64,
    pub max_rows: usize,
    pub licence: String,
    pub notes: String,
    pub checked: String,
}

/// The whole registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermsRegistry {
    pub schema: String,
    pub updated: String,
    pub sources: Vec<SourceTerms>,
    #[serde(default)]
    pub public_sql: Vec<PublicSql>,
}

/// Schema id.
pub const SCHEMA: &str = "nexus-open-library-terms/v1";

/// Known connector ids.
pub const CONNECTORS: &[&str] = &[
    "internet-archive",
    "arxiv",
    "huggingface-datasets",
    "zenodo",
    "github-repos",
    "europe-pmc",
    "gutenberg-catalog",
    "none",
];

fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
        && !h.starts_with('.')
        && !h.ends_with('.')
}

fn date_ok(d: &str) -> bool {
    d.len() == 10
        && d.as_bytes()[4] == b'-'
        && d.as_bytes()[7] == b'-'
        && d.chars().filter(|c| c.is_ascii_digit()).count() == 8
}

impl TermsRegistry {
    /// Parses and validates a registry.
    ///
    /// # Errors
    /// `terms_bad_json`, `terms_wrong_schema`, `terms_invalid` (any field out of bounds), `terms_duplicate_id`.
    pub fn parse(text: &str) -> Result<Self> {
        let reg: TermsRegistry =
            serde_json::from_str(text).map_err(|_| LibraryError("terms_bad_json"))?;
        if reg.schema != SCHEMA {
            return Err(LibraryError("terms_wrong_schema"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for s in &reg.sources {
            let ok = !s.id.is_empty()
                && s.id.len() <= 64
                && s.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && CONNECTORS.contains(&s.connector.as_str())
                && matches!(s.access.as_str(), "api" | "official-export" | "dump" | "key-needed")
                && s.terms_url.starts_with("https://")
                && s.home.starts_with("https://")
                && (s.search_endpoint.is_empty() || s.search_endpoint.starts_with("https://"))
                && !s.hosts.is_empty()
                && s.hosts.iter().all(|h| host_ok(h))
                // SECURITY: never faster than one call a second or 60 a minute, whatever the file says (SC-5).
                && (1000..=600_000).contains(&s.rate.min_interval_ms)
                && (1..=60).contains(&s.rate.per_minute)
                && matches!(s.rate_source.as_str(), "published" | "nexus-default")
                && !s.default_licence.is_empty()
                && date_ok(&s.checked);
            if !ok {
                return Err(LibraryError("terms_invalid"));
            }
            if !ids.insert(s.id.clone()) {
                return Err(LibraryError("terms_duplicate_id"));
            }
        }
        for p in &reg.public_sql {
            let ok = !p.id.is_empty()
                && p.engine == "mysql"
                && p.terms_url.starts_with("https://")
                && !p.servers.is_empty()
                && p.servers.iter().all(|s| host_ok(&s.host) && s.port > 0)
                && !p.user.is_empty()
                && p.user
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                && crate::sql_gate::pattern_ok(&p.database_pattern)
                && (1000..=600_000).contains(&p.min_interval_ms)
                && (1..=10_000).contains(&p.max_rows)
                && date_ok(&p.checked);
            if !ok {
                return Err(LibraryError("terms_invalid"));
            }
            if !ids.insert(p.id.clone()) {
                return Err(LibraryError("terms_duplicate_id"));
            }
        }
        Ok(reg)
    }

    /// The bundled registry.
    ///
    /// # Errors
    /// As [`Self::parse`] (a broken bundle is a build defect; the unit test catches it).
    pub fn bundled() -> Result<Self> {
        Self::parse(crate::BUNDLED_TERMS)
    }

    /// The terms of source `id`.
    pub fn source(&self, id: &str) -> Option<&SourceTerms> {
        self.sources.iter().find(|s| s.id == id)
    }

    /// The public database service `id`.
    pub fn sql(&self, id: &str) -> Option<&PublicSql> {
        self.public_sql.iter().find(|s| s.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_registry_is_valid() {
        let r = TermsRegistry::bundled().expect("bundled terms");
        assert!(r.sources.len() >= 8);
        assert!(r
            .source("arxiv")
            .is_some_and(|s| s.rate.min_interval_ms >= 3000 && s.rate.single_connection));
        assert!(r.sql("ucsc-genome-mysql").is_some_and(|s| !s.automated));
        for s in &r.sources {
            assert!(s.terms_url.starts_with("https://"), "{}", s.id);
        }
    }

    #[test]
    fn too_fast_or_bad_hosts_are_refused() {
        let good = crate::BUNDLED_TERMS;
        let fast = good.replacen("\"min_interval_ms\": 2000", "\"min_interval_ms\": 10", 1);
        assert_eq!(TermsRegistry::parse(&fast).unwrap_err().0, "terms_invalid");
        let host = good.replacen(
            "\"hosts\": [\"archive.org\"]",
            "\"hosts\": [\"archive.org/x\"]",
            1,
        );
        assert_eq!(TermsRegistry::parse(&host).unwrap_err().0, "terms_invalid");
        let schema = good.replacen(SCHEMA, "other/v9", 1);
        assert_eq!(
            TermsRegistry::parse(&schema).unwrap_err().0,
            "terms_wrong_schema"
        );
    }
}
