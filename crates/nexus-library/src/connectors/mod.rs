//! File: crates/nexus-library/src/connectors/mod.rs
//!
//! Purpose: one connector per public source (KNOW-15). A connector builds the search (and optional preview)
//! link for the source's documented API and parses the answer into [`crate::Item`]s. Connectors never fetch:
//! `client.rs` does that through the polite, SSRF-guarded fetcher, so the parsers stay pure and are tested on
//! recorded answers in `tests/fixtures/`.
//!
//! Security: every answer is untrusted. Parsers use serde_json (no recursion limits needed beyond serde's
//! default 128 levels) or a bounded line scanner, cap every string ([`crate::MAX_TITLE_CHARS`], ...), cap the
//! number of results and files, and keep only HTTPS links on the source's listed hosts (CWE-918, CWE-400).

pub mod arxiv;
pub mod europe_pmc;
pub mod github;
pub mod gutenberg;
pub mod huggingface;
pub mod internet_archive;
pub mod zenodo;

use crate::{Item, LibraryError, Result};

/// A connector id from the terms registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connector {
    InternetArchive,
    Arxiv,
    HuggingFace,
    Zenodo,
    GitHub,
    EuropePmc,
    Gutenberg,
}

impl Connector {
    /// The connector for registry id `id`.
    pub fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "internet-archive" => Self::InternetArchive,
            "arxiv" => Self::Arxiv,
            "huggingface-datasets" => Self::HuggingFace,
            "zenodo" => Self::Zenodo,
            "github-repos" => Self::GitHub,
            "europe-pmc" => Self::EuropePmc,
            "gutenberg-catalog" => Self::Gutenberg,
            _ => return None,
        })
    }

    /// The search link for `query`, page `page` (from 1) with `per_page` results, or `None` for connectors that
    /// search a local copy (Gutenberg).
    pub fn search_url(
        self,
        endpoint: &str,
        query: &str,
        page: u32,
        per_page: u32,
    ) -> Option<String> {
        let page = page.max(1);
        let per_page = per_page.clamp(1, 100);
        Some(match self {
            Self::InternetArchive => internet_archive::search_url(endpoint, query, page, per_page),
            Self::Arxiv => arxiv::search_url(endpoint, query, page, per_page),
            Self::HuggingFace => huggingface::search_url(endpoint, query, page, per_page),
            Self::Zenodo => zenodo::search_url(endpoint, query, page, per_page.min(25)),
            Self::GitHub => github::search_url(endpoint, query, page, per_page),
            Self::EuropePmc => europe_pmc::search_url(endpoint, query, page, per_page),
            Self::Gutenberg => return None,
        })
    }

    /// Parses a search answer.
    ///
    /// # Errors
    /// `bad_answer` when the body is not the documented shape.
    pub fn parse_search(self, body: &str) -> Result<Vec<Item>> {
        let mut items = match self {
            Self::InternetArchive => internet_archive::parse_search(body),
            Self::Arxiv => arxiv::parse_search(body),
            Self::HuggingFace => huggingface::parse_search(body),
            Self::Zenodo => zenodo::parse_search(body),
            Self::GitHub => github::parse_search(body),
            Self::EuropePmc => europe_pmc::parse_search(body),
            Self::Gutenberg => Err(LibraryError("bad_answer")),
        }?;
        items.truncate(crate::MAX_RESULTS);
        Ok(items)
    }

    /// A search link that finds exactly the item `id`, or `None` when `id` is not a well-formed id for the source
    /// (or the connector searches a local copy). Used by [`crate::client::Library::lookup`] so a download always
    /// starts from the source's own record, never from a licence or file list that a caller supplied.
    ///
    /// Security: the id is checked against the source's id grammar before it goes into a query (CWE-74).
    pub fn lookup_url(self, endpoint: &str, id: &str) -> Option<String> {
        match self {
            Self::InternetArchive if internet_archive::id_ok(id) => Some(
                internet_archive::search_url(endpoint, &format!("identifier:{id}"), 1, 5),
            ),
            Self::Arxiv if arxiv::id_ok(id) => Some(format!(
                "{endpoint}?id_list={}&max_results=1",
                crate::text::enc(id)
            )),
            Self::HuggingFace if huggingface::id_ok(id) => {
                Some(huggingface::search_url(endpoint, id, 1, 20))
            }
            Self::Zenodo
                if !id.is_empty() && id.len() <= 12 && id.bytes().all(|b| b.is_ascii_digit()) =>
            {
                Some(zenodo::search_url(endpoint, &format!("recid:{id}"), 1, 5))
            }
            Self::GitHub if github::full_name_ok(id) => {
                Some(github::search_url(endpoint, &format!("repo:{id}"), 1, 5))
            }
            Self::EuropePmc if europe_pmc::pmcid_ok(id) => Some(europe_pmc::search_url(
                endpoint,
                &format!("PMCID:{id}"),
                1,
                5,
            )),
            _ => None,
        }
    }

    /// The preview link that lists an item's files, when the search answer does not.
    pub fn preview_url(self, item: &Item) -> Option<String> {
        match self {
            Self::InternetArchive => Some(internet_archive::metadata_url(&item.id)),
            Self::HuggingFace => Some(huggingface::tree_url(&item.id)),
            _ => None,
        }
    }

    /// Fills `item` from a preview answer.
    ///
    /// # Errors
    /// `bad_answer`.
    pub fn apply_preview(self, item: &mut Item, body: &str) -> Result<()> {
        match self {
            Self::InternetArchive => internet_archive::apply_metadata(item, body),
            Self::HuggingFace => huggingface::apply_tree(item, body),
            _ => Ok(()),
        }
    }
}

/// Shared JSON helpers.
pub(crate) fn as_str<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

/// A string or the first string of an array (Internet Archive returns both shapes).
pub(crate) fn str_or_first(v: &serde_json::Value, key: &str) -> String {
    match v.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(a)) => {
            a.iter().find_map(|x| x.as_str()).unwrap_or("").to_string()
        }
        _ => String::new(),
    }
}

/// All strings of a string-or-array field, capped.
pub(crate) fn strings(v: &serde_json::Value, key: &str, max: usize) -> Vec<String> {
    let out: Vec<String> = match v.get(key) {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    out.into_iter()
        .take(max)
        .map(|s| crate::text::clean(&s, 120))
        .filter(|s| !s.is_empty())
        .collect()
}

/// A four-digit year from the start of a date-like string.
pub(crate) fn year_of(s: &str) -> Option<i32> {
    let y: String = s.trim().chars().take(4).collect();
    (y.len() == 4 && y.chars().all(|c| c.is_ascii_digit()))
        .then(|| y.parse().ok())
        .flatten()
}
