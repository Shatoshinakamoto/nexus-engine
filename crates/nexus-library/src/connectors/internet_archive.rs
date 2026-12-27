//! File: crates/nexus-library/src/connectors/internet_archive.rs
//!
//! Purpose: Internet Archive connector. Search uses the documented Advanced Search API
//! (`advancedsearch.php`, JSON output); a preview reads `/metadata/<identifier>` to list the item's files
//! with their published size, MD5 and SHA-1.
//!
//! Security: identifiers are checked against the archive's own character set before they go into a link
//! (CWE-22/CWE-74); download links are built only as `https://archive.org/download/<id>/<file>` with the file
//! name percent-encoded; derived and metadata files are skipped. See `connectors/mod.rs`.

use serde_json::Value;

use super::{as_str, str_or_first, strings, year_of};
use crate::text::{clean, enc, format_label, plain_text};
use crate::{
    FileRef, Item, LibraryError, Result, MAX_FILES_PER_ITEM, MAX_SUMMARY_CHARS, MAX_TITLE_CHARS,
};

/// Search link (texts only; fields limited to what NEXUS shows).
pub fn search_url(endpoint: &str, query: &str, page: u32, per_page: u32) -> String {
    let q = format!("({}) AND mediatype:(texts OR data)", query.trim());
    let mut url = format!("{endpoint}?q={}", enc(&q));
    for f in [
        "identifier",
        "title",
        "creator",
        "year",
        "date",
        "licenseurl",
        "mediatype",
        "description",
    ] {
        url.push_str("&fl%5B%5D=");
        url.push_str(f);
    }
    url.push_str(&format!("&rows={per_page}&page={page}&output=json"));
    url
}

/// `true` when `id` is a well-formed archive identifier.
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 100
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !id.starts_with('.')
}

/// Preview link.
pub fn metadata_url(id: &str) -> String {
    format!("https://archive.org/metadata/{}", enc(id))
}

/// Parses an Advanced Search answer.
pub fn parse_search(body: &str) -> Result<Vec<Item>> {
    let v: Value = serde_json::from_str(body).map_err(|_| LibraryError("bad_answer"))?;
    let docs = v
        .get("response")
        .and_then(|r| r.get("docs"))
        .and_then(|d| d.as_array())
        .ok_or(LibraryError("bad_answer"))?;
    let mut out = Vec::new();
    for d in docs {
        let id = as_str(d, "identifier");
        if !id_ok(id) {
            continue;
        }
        let year = year_of(&str_or_first(d, "year")).or_else(|| year_of(&str_or_first(d, "date")));
        out.push(Item {
            source: "internet-archive".into(),
            id: id.to_string(),
            title: plain_text(&str_or_first(d, "title"), MAX_TITLE_CHARS),
            authors: strings(d, "creator", 8),
            year,
            kind: if str_or_first(d, "mediatype") == "data" {
                "dataset".into()
            } else {
                "text".into()
            },
            landing_url: format!("https://archive.org/details/{}", enc(id)),
            summary: plain_text(&str_or_first(d, "description"), MAX_SUMMARY_CHARS),
            licence_raw: clean(&str_or_first(d, "licenseurl"), 200),
            files: Vec::new(),
            flags: Vec::new(),
        });
    }
    Ok(out)
}

/// Fills `item.files` (and the licence, when the search answer had none) from `/metadata/<id>`.
pub fn apply_metadata(item: &mut Item, body: &str) -> Result<()> {
    let v: Value = serde_json::from_str(body).map_err(|_| LibraryError("bad_answer"))?;
    if !id_ok(&item.id) {
        return Err(LibraryError("bad_answer"));
    }
    if let Some(m) = v.get("metadata") {
        if item.licence_raw.is_empty() {
            item.licence_raw = clean(&str_or_first(m, "licenseurl"), 200);
        }
        // Items the archive marks as lending-only or access-restricted are never downloaded.
        let restricted = str_or_first(m, "access-restricted-item");
        if restricted == "true" && !item.flags.iter().any(|f| f == "restricted") {
            item.flags.push("restricted".into());
        }
    }
    let files = v
        .get("files")
        .and_then(|f| f.as_array())
        .ok_or(LibraryError("bad_answer"))?;
    item.files.clear();
    for f in files {
        let name = as_str(f, "name");
        // Only the uploader's own files; derived OCR/thumbnail/metadata files are skipped.
        if as_str(f, "source") != "original"
            || name.is_empty()
            || name.contains("..")
            || name.starts_with('/')
        {
            continue;
        }
        if name.ends_with("_meta.xml")
            || name.ends_with("_files.xml")
            || name.ends_with(".sqlite")
            || name.ends_with("_meta.sqlite")
        {
            continue;
        }
        let path: String = name.split('/').map(enc).collect::<Vec<_>>().join("/");
        let checksum = match (as_str(f, "sha1"), as_str(f, "md5")) {
            (s, _) if s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()) => {
                Some(format!("sha1:{s}"))
            }
            (_, m) if m.len() == 32 && m.chars().all(|c| c.is_ascii_hexdigit()) => {
                Some(format!("md5:{m}"))
            }
            _ => None,
        };
        item.files.push(FileRef {
            name: clean(name, 200),
            url: format!("https://archive.org/download/{}/{}", enc(&item.id), path),
            format: format_label(name),
            size: as_str(f, "size").parse().ok(),
            checksum,
        });
        if item.files.len() >= MAX_FILES_PER_ITEM {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEARCH: &str = include_str!("../../tests/fixtures/internet_archive_search.json");
    const META: &str = include_str!("../../tests/fixtures/internet_archive_metadata.json");

    #[test]
    fn parses_search_and_metadata() {
        let items = parse_search(SEARCH).unwrap();
        assert_eq!(items.len(), 3);
        let gov = items
            .iter()
            .find(|i| i.id == "gov.uscourts.wiwb.159019")
            .unwrap();
        assert_eq!(gov.licence_raw, "https://www.usa.gov/government-works");
        assert_eq!(
            gov.landing_url,
            "https://archive.org/details/gov.uscourts.wiwb.159019"
        );
        let mut it = gov.clone();
        apply_metadata(&mut it, META).unwrap();
        assert_eq!(it.files.len(), 2);
        assert!(it.files[0]
            .url
            .starts_with("https://archive.org/download/gov.uscourts.wiwb.159019/"));
        assert_eq!(
            it.files[0].checksum.as_deref(),
            Some("sha1:fae3b6df9ba451b9520d33040bd2bd49b77fe197")
        );
        assert_eq!(it.files[0].format, "pdf");
    }

    #[test]
    fn bad_ids_and_paths_are_dropped() {
        assert!(!id_ok("../etc"));
        assert!(!id_ok("a/b"));
        let body = r#"{"response":{"docs":[{"identifier":"../x","title":"t"},{"identifier":"ok_1","title":"t"}]}}"#;
        let items = parse_search(body).unwrap();
        assert_eq!(items.len(), 1);
        let mut it = items[0].clone();
        let meta = r#"{"metadata":{},"files":[{"name":"../../evil","source":"original"},{"name":"a b.txt","source":"original","size":"5"}]}"#;
        apply_metadata(&mut it, meta).unwrap();
        assert_eq!(it.files.len(), 1);
        assert_eq!(
            it.files[0].url,
            "https://archive.org/download/ok_1/a%20b.txt"
        );
        assert!(parse_search("not json").is_err());
    }
}
