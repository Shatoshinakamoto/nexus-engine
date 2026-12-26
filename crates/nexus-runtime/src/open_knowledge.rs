// =============================================================================
// File: crates/nexus-runtime/src/open_knowledge.rs
// Purpose: Section A-8 / KNOW-02 — license-aware open-knowledge catalog loader,
//          keyword/category search, fail-closed training/share licence gate, and
//          ingestion plan builder (feeds `nexus-sitelearn`, `catdb`, and `NXDB`).
// Security & Legal Controls:
//   - Fails closed on `verify-per-file` / `unknown` licences for training or hub
//     redistribution (aligns with `NXDB-79` / `NXDB-85`).
//   - Blocks non-commercial (`CC-BY-NC-*`) sources unless explicitly opted in.
//   - Enforces URL scheme `https://` and bounded catalog size (`CWE-20`, `CWE-400`).
// Dependencies: `serde`, `serde_json`.
// =============================================================================

//! License-gated open-knowledge catalog search and ingestion planning (`KNOW-02`).

use serde::{Deserialize, Serialize};
use std::fmt;

/// Expected catalog schema tag.
pub const CATALOG_SCHEMA: &str = "nexus-open-knowledge-catalog/v1";
/// Maximum entries loaded from a catalog JSON (`CWE-400`).
pub const MAX_CATALOG_SOURCES: usize = 10_000;

/// User-selected destination for matched open-knowledge sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestDestination {
    /// Fetch and store locally only (no indexing or dataset export).
    DownloadOnly,
    /// Index cleaned passages into a category database (`catdb` / `NXDB`).
    IndexKnowledgeDb,
    /// Emit a training JSONL dataset alongside a mandatory per-source licence manifest.
    PrepareTrainingJsonl,
}

/// Policy enforced before selecting sources for download, indexing, or training.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LicensePolicy {
    /// Allow `CC-BY-NC-*` / `commercial_ok: false` verified licences.
    pub allow_non_commercial: bool,
    /// Reject unverified / `verify-per-file` / `unknown` licences.
    pub require_verified_license: bool,
}

impl Default for LicensePolicy {
    fn default() -> Self {
        Self {
            allow_non_commercial: false,
            require_verified_license: true,
        }
    }
}

/// Root document of `registry/open-knowledge-sources-v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenKnowledgeCatalog {
    pub schema: String,
    pub updated: String,
    pub sources: Vec<KnowledgeSource>,
}

/// One catalog entry with explicit licence and provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeSource {
    pub id: String,
    pub title: String,
    pub url: String,
    pub format: String,
    pub category: String,
    pub keywords: Vec<String>,
    pub license: String,
    pub license_verified: bool,
    pub commercial_ok: bool,
    pub notes: String,
}

/// Planned action entry emitted for user confirmation (or opt-in auto-queue).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestPlan {
    pub destination: IngestDestination,
    pub require_confirmation: bool,
    pub accepted_ids: Vec<String>,
    pub refused: Vec<(String, String)>,
}

/// Error returned while validating a catalog document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    BadJson,
    WrongSchema,
    TooManySources,
    InsecureUrl(String),
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadJson => write!(f, "invalid open-knowledge catalog JSON"),
            Self::WrongSchema => write!(f, "unexpected catalog schema"),
            Self::TooManySources => write!(f, "catalog exceeds max source count"),
            Self::InsecureUrl(id) => write!(f, "source '{id}' must use https://"),
        }
    }
}

impl std::error::Error for CatalogError {}

/// Parses and validates an open-knowledge catalog document.
pub fn parse_catalog(json: &str) -> Result<OpenKnowledgeCatalog, CatalogError> {
    let cat: OpenKnowledgeCatalog =
        serde_json::from_str(json).map_err(|_| CatalogError::BadJson)?;
    if cat.schema != CATALOG_SCHEMA {
        return Err(CatalogError::WrongSchema);
    }
    if cat.sources.len() > MAX_CATALOG_SOURCES {
        return Err(CatalogError::TooManySources);
    }
    for s in &cat.sources {
        if !s.url.starts_with("https://") {
            return Err(CatalogError::InsecureUrl(s.id.clone()));
        }
    }
    Ok(cat)
}

/// Checks whether a source satisfies `policy` for `destination`.
///
/// Training (`PrepareTrainingJsonl`) always requires a verified licence regardless of
/// `policy.require_verified_license` (fail closed, aligns with `NXDB-79`).
pub fn check_license(
    src: &KnowledgeSource,
    policy: LicensePolicy,
    destination: IngestDestination,
) -> Option<&'static str> {
    let needs_verified =
        policy.require_verified_license || destination == IngestDestination::PrepareTrainingJsonl;
    if needs_verified
        && (!src.license_verified || src.license == "verify-per-file" || src.license == "unknown")
    {
        return Some("license_unverified");
    }
    if !policy.allow_non_commercial && !src.commercial_ok {
        return Some("non_commercial_only");
    }
    None
}

/// Searches catalog entries by case-insensitive keyword and optional exact category.
pub fn search_sources<'a>(
    catalog: &'a OpenKnowledgeCatalog,
    query: &str,
    category: Option<&str>,
) -> Vec<&'a KnowledgeSource> {
    let q = query.trim().to_ascii_lowercase();
    catalog
        .sources
        .iter()
        .filter(|s| {
            if let Some(cat) = category {
                if !s.category.eq_ignore_ascii_case(cat.trim()) {
                    return false;
                }
            }
            if q.is_empty() {
                return true;
            }
            s.title.to_ascii_lowercase().contains(&q)
                || s.id.to_ascii_lowercase().contains(&q)
                || s.category.to_ascii_lowercase().contains(&q)
                || s.keywords
                    .iter()
                    .any(|k| k.to_ascii_lowercase().contains(&q))
        })
        .collect()
}

/// Builds a gated ingestion plan for selected source IDs.
pub fn build_ingest_plan(
    catalog: &OpenKnowledgeCatalog,
    selected_ids: &[&str],
    destination: IngestDestination,
    policy: LicensePolicy,
    auto_approved: bool,
) -> IngestPlan {
    let mut accepted_ids = Vec::new();
    let mut refused = Vec::new();
    for &id in selected_ids {
        let Some(src) = catalog.sources.iter().find(|s| s.id == id) else {
            refused.push((id.to_string(), "unknown_source".to_string()));
            continue;
        };
        if let Some(reason) = check_license(src, policy, destination) {
            refused.push((id.to_string(), reason.to_string()));
            continue;
        }
        accepted_ids.push(src.id.clone());
    }
    IngestPlan {
        destination,
        require_confirmation: !auto_approved,
        accepted_ids,
        refused,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUNDLED: &str = include_str!("../../../registry/open-knowledge-sources-v1.json");

    #[test]
    fn bundled_catalog_parses_and_enforces_license_gate() {
        let cat = parse_catalog(BUNDLED).unwrap();
        assert!(cat.sources.len() >= 4);

        let hits = search_sources(&cat, "assembly", Some("computer-architecture"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "umn-computer-org-asm-1e");

        // Strict default policy blocks both unverified and NC sources for training.
        let plan = build_ingest_plan(
            &cat,
            &[
                "ebookfoundation-free-programming-books",
                "umn-computer-org-asm-1e",
                "justinhartman-ui-ux-design-library",
            ],
            IngestDestination::PrepareTrainingJsonl,
            LicensePolicy::default(),
            false,
        );
        assert!(plan.require_confirmation);
        assert_eq!(
            plan.accepted_ids,
            vec!["ebookfoundation-free-programming-books"]
        );
        assert!(plan.refused.contains(&(
            "umn-computer-org-asm-1e".into(),
            "non_commercial_only".into()
        )));
        assert!(plan.refused.contains(&(
            "justinhartman-ui-ux-design-library".into(),
            "license_unverified".into()
        )));

        // Opting into NC allows UMN textbook, while verify-per-file stays blocked for training.
        let plan_nc = build_ingest_plan(
            &cat,
            &[
                "umn-computer-org-asm-1e",
                "justinhartman-ui-ux-design-library",
            ],
            IngestDestination::PrepareTrainingJsonl,
            LicensePolicy {
                allow_non_commercial: true,
                require_verified_license: false,
            },
            true,
        );
        assert!(!plan_nc.require_confirmation);
        assert_eq!(plan_nc.accepted_ids, vec!["umn-computer-org-asm-1e"]);
        assert_eq!(plan_nc.refused.len(), 1);
    }

    #[test]
    fn rejects_non_https_source() {
        let bad = BUNDLED.replace("https://archive.org/", "http://archive.org/");
        assert!(matches!(
            parse_catalog(&bad),
            Err(CatalogError::InsecureUrl(_))
        ));
    }
}
