//! File: crates/nexus-library/src/connectors/zenodo.rs
//!
//! Purpose: Zenodo connector. Search uses `GET /api/records?q=..&size=..&page=..` (anonymous: 30 requests a
//! minute, 25 results a page, Zenodo blog 2025-11-25). Each record carries its licence id, access right and
//! files with MD5 checksums, so no preview call is needed. Records that are not `open` are flagged and never
//! downloaded.
//!
//! Security: only file links on zenodo.org are kept (the client re-checks hosts, CWE-918); record ids must be
//! digits; every string is capped (CWE-400).

use serde_json::Value;

use super::{as_str, year_of};
use crate::text::{clean, enc, format_label, plain_text};
use crate::{
    FileRef, Item, LibraryError, Result, MAX_FILES_PER_ITEM, MAX_SUMMARY_CHARS, MAX_TITLE_CHARS,
};

/// Search link.
pub fn search_url(endpoint: &str, query: &str, page: u32, per_page: u32) -> String {
    format!(
        "{endpoint}?q={}&size={per_page}&page={page}",
        enc(query.trim())
    )
}

/// Parses a search answer.
pub fn parse_search(body: &str) -> Result<Vec<Item>> {
    let v: Value = serde_json::from_str(body).map_err(|_| LibraryError("bad_answer"))?;
    let hits = v
        .get("hits")
        .and_then(|h| h.get("hits"))
        .and_then(|h| h.as_array())
        .ok_or(LibraryError("bad_answer"))?;
    let mut out = Vec::new();
    for h in hits {
        let id = match h.get("id") {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(s)) if s.chars().all(|c| c.is_ascii_digit()) => s.clone(),
            _ => continue,
        };
        if id.is_empty() || id.len() > 20 {
            continue;
        }
        let md = h.get("metadata").cloned().unwrap_or(Value::Null);
        let authors = md
            .get("creators")
            .and_then(|c| c.as_array())
            .map(|a| {
                a.iter()
                    .take(8)
                    .map(|c| clean(as_str(c, "name"), 120))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let licence = md
            .get("license")
            .map(|l| as_str(l, "id").to_string())
            .unwrap_or_default();
        let access = as_str(&md, "access_right");
        let mut flags = Vec::new();
        match access {
            "open" => {}
            "embargoed" => flags.push("embargoed".to_string()),
            _ => flags.push("restricted".to_string()),
        }
        let kind = match md.get("resource_type").map(|r| as_str(r, "type")) {
            Some("dataset") => "dataset",
            Some("publication") => "paper",
            Some("software") => "repository",
            _ => "text",
        };
        let mut files = Vec::new();
        for f in h
            .get("files")
            .and_then(|f| f.as_array())
            .into_iter()
            .flatten()
        {
            let key = as_str(f, "key");
            let link = f.get("links").map(|l| as_str(l, "self")).unwrap_or("");
            if key.is_empty() || !link.starts_with("https://zenodo.org/") {
                continue;
            }
            let checksum = as_str(f, "checksum");
            files.push(FileRef {
                name: clean(key, 200),
                url: link.to_string(),
                format: format_label(key),
                size: f.get("size").and_then(|s| s.as_u64()),
                checksum: (checksum.starts_with("md5:") && checksum.len() == 36)
                    .then(|| checksum.to_string()),
            });
            if files.len() >= MAX_FILES_PER_ITEM {
                break;
            }
        }
        out.push(Item {
            source: "zenodo".into(),
            id: id.clone(),
            title: plain_text(as_str(&md, "title"), MAX_TITLE_CHARS),
            authors,
            year: year_of(as_str(&md, "publication_date")),
            kind: kind.into(),
            landing_url: format!("https://zenodo.org/records/{id}"),
            summary: plain_text(as_str(&md, "description"), MAX_SUMMARY_CHARS),
            licence_raw: clean(&licence, 120),
            files,
            flags,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_recorded_search() {
        let items = parse_search(include_str!("../../tests/fixtures/zenodo_search.json")).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "23077368");
        assert_eq!(items[0].licence_raw, "cc-by-4.0");
        assert_eq!(items[0].kind, "dataset");
        assert_eq!(items[0].files.len(), 3);
        assert!(items[0].files[0]
            .checksum
            .as_deref()
            .unwrap()
            .starts_with("md5:"));
        assert!(items[0].flags.is_empty());
    }

    #[test]
    fn closed_records_are_flagged_and_foreign_links_dropped() {
        let body = r#"{"hits":{"hits":[{"id":7,"metadata":{"title":"x","access_right":"closed"},
            "files":[{"key":"a.csv","links":{"self":"https://evil.example/a.csv"}}]}]}}"#;
        let items = parse_search(body).unwrap();
        assert_eq!(items[0].flags, vec!["restricted".to_string()]);
        assert!(items[0].files.is_empty());
    }
}
