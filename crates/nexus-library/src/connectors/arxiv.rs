//! File: crates/nexus-library/src/connectors/arxiv.rs
//!
//! Purpose: arXiv connector. Search uses the arXiv API (`export.arxiv.org/api/query`, Atom XML). The terms of
//! use (info.arxiv.org/help/api/tou.html, read 2026-12-26) allow one request every three seconds on one
//! connection; metadata is CC0 1.0; e-prints may be used for personal use or research and passed on only when
//! the paper's own licence allows. The Atom answer does not carry the paper's licence, so items keep the
//! registry default (`LicenseRef-arXiv-nonexclusive-distrib-1.0`): download and keep for research, no
//! sharing, no training — until the per-paper licence lookup (row KNOW-15b) lands.
//!
//! Security: a bounded, non-recursive tag scanner (no XML entity expansion beyond the five predefined
//! entities, so no billion-laughs, CWE-776); ids are checked before they become links (CWE-74).

use crate::text::{clean, enc};
use crate::{FileRef, Item, LibraryError, Result, MAX_RESULTS, MAX_SUMMARY_CHARS, MAX_TITLE_CHARS};

/// Search link (all fields; newest relevance order is the API's default).
pub fn search_url(endpoint: &str, query: &str, page: u32, per_page: u32) -> String {
    let start = (page - 1) * per_page;
    format!(
        "{endpoint}?search_query={}&start={start}&max_results={per_page}",
        enc(&format!("all:{}", query.trim()))
    )
}

/// `true` for a new-style (`2210.15016v2`) or old-style (`hep-th/9901001v1`) arXiv id.
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 40
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '/'))
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Text of the first `<tag>...</tag>` in `s`.
fn tag<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}");
    let close = format!("</{name}>");
    let i = s.find(&open)?;
    let after = &s[i + open.len()..];
    let gt = after.find('>')?;
    if after[..gt].ends_with('/') {
        return Some("");
    }
    let body = &after[gt + 1..];
    let j = body.find(&close)?;
    Some(&body[..j])
}

/// Parses an arXiv Atom answer.
pub fn parse_search(body: &str) -> Result<Vec<Item>> {
    if !body.contains("<feed") {
        return Err(LibraryError("bad_answer"));
    }
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find("<entry>") {
        let after = &rest[i + 7..];
        let Some(j) = after.find("</entry>") else {
            break;
        };
        let e = &after[..j];
        rest = &after[j + 8..];
        let raw_id = tag(e, "id").unwrap_or("").trim();
        let id = raw_id.rsplit_once("/abs/").map(|(_, b)| b).unwrap_or("");
        if !id_ok(id) {
            continue;
        }
        let mut authors = Vec::new();
        let mut a_rest = e;
        while let Some(k) = a_rest.find("<author>") {
            let a = &a_rest[k + 8..];
            let end = a.find("</author>").unwrap_or(a.len());
            if let Some(n) = tag(&a[..end], "name") {
                authors.push(clean(&unescape(n), 120));
            }
            a_rest = &a[end..];
            if authors.len() >= 8 {
                break;
            }
        }
        let year = tag(e, "published").and_then(super::year_of);
        out.push(Item {
            source: "arxiv".into(),
            id: id.to_string(),
            title: clean(&unescape(tag(e, "title").unwrap_or("")), MAX_TITLE_CHARS),
            authors,
            year,
            kind: "paper".into(),
            landing_url: format!("https://arxiv.org/abs/{id}"),
            summary: clean(
                &unescape(tag(e, "summary").unwrap_or("")),
                MAX_SUMMARY_CHARS,
            ),
            licence_raw: String::new(),
            files: vec![FileRef {
                name: format!("{}.pdf", id.replace('/', "_")),
                url: format!("https://arxiv.org/pdf/{id}"),
                format: "pdf".into(),
                size: None,
                checksum: None,
            }],
            flags: Vec::new(),
        });
        if out.len() >= MAX_RESULTS {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_recorded_answer() {
        let items = parse_search(include_str!("../../tests/fixtures/arxiv_search.xml")).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "2210.15016v2");
        assert_eq!(items[0].title, "TPU-MLIR: A Compiler For TPU Using MLIR");
        assert_eq!(items[0].files[0].url, "https://arxiv.org/pdf/2210.15016v2");
        assert!(!items[0].authors.is_empty());
        assert!(items[0].licence_raw.is_empty());
    }

    #[test]
    fn refuses_odd_ids_and_bodies() {
        assert!(!id_ok("../x"));
        assert!(id_ok("hep-th/9901001v1"));
        assert!(parse_search("{}").is_err());
        let body =
            "<feed><entry><id>http://arxiv.org/abs/../../x</id><title>t</title></entry></feed>";
        assert!(parse_search(body).unwrap().is_empty());
    }
}
