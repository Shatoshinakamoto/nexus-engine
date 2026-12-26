//! File: crates/nexus-library/src/connectors/huggingface.rs
//!
//! Purpose: Hugging Face datasets connector. Search uses `GET /api/datasets?search=..&full=true` (public Hub
//! API); a preview lists the files of the dataset's `main` branch with `GET /api/datasets/<id>/tree/main`.
//! The licence comes from the dataset card (`license:*` tags); a dataset under several licences offers the
//! first one NEXUS recognises (dual licensing lets the user pick one). Gated or private datasets are listed
//! but flagged so they are never downloaded.
//!
//! Security: dataset ids must be `owner/name` from the Hub's own character set (CWE-74, CWE-22); file paths in
//! links are percent-encoded segment by segment; directories are not followed (bounded preview, CWE-400).

use serde_json::Value;

use super::{as_str, year_of};
use crate::text::{clean, enc, format_label};
use crate::{
    FileRef, Item, LibraryError, Result, MAX_FILES_PER_ITEM, MAX_SUMMARY_CHARS, MAX_TITLE_CHARS,
};

/// Search link.
pub fn search_url(endpoint: &str, query: &str, page: u32, per_page: u32) -> String {
    // The Hub pages with cursors; NEXUS asks for the first `page * per_page` and keeps the last page.
    let limit = (page * per_page).min(100);
    format!(
        "{endpoint}?search={}&limit={limit}&full=true",
        enc(query.trim())
    )
}

/// `true` for `owner/name`.
pub fn id_ok(id: &str) -> bool {
    let Some((o, n)) = id.split_once('/') else {
        return false;
    };
    let part = |s: &str| {
        !s.is_empty()
            && s.len() <= 96
            && !s.starts_with('.')
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    part(o) && part(n)
}

/// Preview link.
pub fn tree_url(id: &str) -> String {
    let (o, n) = id.split_once('/').unwrap_or(("", ""));
    format!(
        "https://huggingface.co/api/datasets/{}/{}/tree/main",
        enc(o),
        enc(n)
    )
}

/// Parses a search answer (a JSON array of datasets).
pub fn parse_search(body: &str) -> Result<Vec<Item>> {
    let v: Value = serde_json::from_str(body).map_err(|_| LibraryError("bad_answer"))?;
    let arr = v.as_array().ok_or(LibraryError("bad_answer"))?;
    let mut out = Vec::new();
    for d in arr {
        let id = as_str(d, "id");
        if !id_ok(id) {
            continue;
        }
        let tags: Vec<&str> = d
            .get("tags")
            .and_then(|t| t.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        let licences: Vec<&str> = tags
            .iter()
            .filter_map(|t| t.strip_prefix("license:"))
            .collect();
        let licence = licences
            .iter()
            .find(|l| crate::licence::normalise(l).known)
            .or(licences.first())
            .map(|s| s.to_string())
            .unwrap_or_default();
        let mut flags = Vec::new();
        // `gated` is false, "auto" or "manual"; anything but false needs the person on the website.
        if !matches!(d.get("gated"), None | Some(Value::Bool(false))) {
            flags.push("gated".to_string());
        }
        if d.get("private").and_then(|p| p.as_bool()) == Some(true)
            || d.get("disabled").and_then(|p| p.as_bool()) == Some(true)
        {
            flags.push("restricted".to_string());
        }
        let title = d
            .get("cardData")
            .and_then(|c| c.get("pretty_name"))
            .and_then(|p| p.as_str())
            .unwrap_or(id);
        let (owner, _) = id.split_once('/').unwrap_or(("", ""));
        out.push(Item {
            source: "huggingface-datasets".into(),
            id: id.to_string(),
            title: clean(title, MAX_TITLE_CHARS),
            authors: vec![clean(owner, 120)],
            year: year_of(as_str(d, "createdAt")),
            kind: "dataset".into(),
            landing_url: format!("https://huggingface.co/datasets/{id}"),
            summary: clean(as_str(d, "description"), MAX_SUMMARY_CHARS),
            licence_raw: clean(&licence, 120),
            files: Vec::new(),
            flags,
        });
    }
    Ok(out)
}

/// Fills `item.files` from a tree answer (top-level files only; LFS files carry their SHA-256).
pub fn apply_tree(item: &mut Item, body: &str) -> Result<()> {
    if !id_ok(&item.id) {
        return Err(LibraryError("bad_answer"));
    }
    let v: Value = serde_json::from_str(body).map_err(|_| LibraryError("bad_answer"))?;
    let arr = v.as_array().ok_or(LibraryError("bad_answer"))?;
    item.files.clear();
    for f in arr {
        if as_str(f, "type") != "file" {
            continue;
        }
        let path = as_str(f, "path");
        if path.is_empty()
            || path.contains("..")
            || path.starts_with('/')
            || path.starts_with(".git")
        {
            continue;
        }
        let checksum = f
            .get("lfs")
            .and_then(|l| l.get("oid"))
            .and_then(|o| o.as_str())
            .filter(|o| o.len() == 64 && o.chars().all(|c| c.is_ascii_hexdigit()))
            .map(|o| format!("sha256:{o}"));
        let enc_path: String = path.split('/').map(enc).collect::<Vec<_>>().join("/");
        item.files.push(FileRef {
            name: clean(path, 200),
            url: format!(
                "https://huggingface.co/datasets/{}/resolve/main/{enc_path}",
                item.id
            ),
            format: format_label(path),
            size: f.get("size").and_then(|s| s.as_u64()),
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

    #[test]
    fn parses_recorded_search() {
        let items = parse_search(include_str!(
            "../../tests/fixtures/huggingface_datasets_search.json"
        ))
        .unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].id, "wikimedia/wikipedia");
        assert_eq!(items[0].licence_raw, "cc-by-sa-3.0");
        assert!(items[0].flags.is_empty());
    }

    #[test]
    fn gated_and_tree() {
        let body = r#"[{"id":"a/b","gated":"manual","tags":["license:mit"]},{"id":"../x"}]"#;
        let items = parse_search(body).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].flags, vec!["gated".to_string()]);
        let mut it = items[0].clone();
        let tree = r#"[{"type":"directory","path":"d"},{"type":"file","path":"data/train.parquet","size":10,
            "lfs":{"oid":"ee7b8da9e381df27b9e3f7758a159ab2bdaa4dbaa910546cbbc47e0cb44e4f59"}},{"type":"file","path":"../x"}]"#;
        apply_tree(&mut it, tree).unwrap();
        assert_eq!(it.files.len(), 1);
        assert_eq!(
            it.files[0].url,
            "https://huggingface.co/datasets/a/b/resolve/main/data/train.parquet"
        );
        assert_eq!(it.files[0].format, "parquet");
        assert!(it.files[0]
            .checksum
            .as_deref()
            .unwrap()
            .starts_with("sha256:"));
    }
}
