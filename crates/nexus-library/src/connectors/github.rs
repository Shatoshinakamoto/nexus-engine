//! File: crates/nexus-library/src/connectors/github.rs
//!
//! Purpose: GitHub repositories connector. Search uses `GET /search/repositories` (without a token 10
//! requests a minute, docs.github.com/en/rest/search/search). The licence is the repository's detected SPDX
//! id; `NOASSERTION` or none stays unknown. Repositories are not downloaded as archives: the "learn" step
//! hands the HTTPS clone link to the existing code-learn path in nexus-sitelearn.
//!
//! Security: `owner/name` checked against GitHub's character set (CWE-74); only `https://github.com/` links
//! are kept; strings capped (CWE-400).

use serde_json::Value;

use super::{as_str, year_of};
use crate::text::{clean, enc};
use crate::{FileRef, Item, LibraryError, Result, MAX_SUMMARY_CHARS, MAX_TITLE_CHARS};

/// Search link.
pub fn search_url(endpoint: &str, query: &str, page: u32, per_page: u32) -> String {
    format!(
        "{endpoint}?q={}&per_page={per_page}&page={page}",
        enc(query.trim())
    )
}

/// `true` for `owner/name`.
pub fn full_name_ok(n: &str) -> bool {
    let Some((o, r)) = n.split_once('/') else {
        return false;
    };
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    ok(o) && ok(r)
}

/// Percent-encodes each segment of a branch name, keeping `/` between segments.
fn enc_path(b: &str) -> String {
    b.split('/').map(enc).collect::<Vec<_>>().join("/")
}

/// Parses a search answer.
pub fn parse_search(body: &str) -> Result<Vec<Item>> {
    let v: Value = serde_json::from_str(body).map_err(|_| LibraryError("bad_answer"))?;
    let items = v
        .get("items")
        .and_then(|i| i.as_array())
        .ok_or(LibraryError("bad_answer"))?;
    let mut out = Vec::new();
    for r in items {
        let name = as_str(r, "full_name");
        if !full_name_ok(name) {
            continue;
        }
        let spdx = r.get("license").map(|l| as_str(l, "spdx_id")).unwrap_or("");
        let owner = name.split('/').next().unwrap_or("");
        // The README of the default branch is the one file offered; whole repositories are learned through the
        // code-learn path (nexus-sitelearn), not stored as archives here.
        let branch = as_str(r, "default_branch");
        let branch_ok = !branch.is_empty()
            && branch.len() <= 100
            && !branch.contains("..")
            && branch
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'));
        let files = if branch_ok {
            vec![FileRef {
                name: "README.md".into(),
                url: format!(
                    "https://raw.githubusercontent.com/{name}/{}/README.md",
                    enc_path(branch)
                ),
                format: "md".into(),
                size: None,
                checksum: None,
            }]
        } else {
            Vec::new()
        };
        out.push(Item {
            source: "github-repos".into(),
            id: name.to_string(),
            title: clean(name, MAX_TITLE_CHARS),
            authors: vec![clean(owner, 120)],
            year: year_of(as_str(r, "created_at")),
            kind: "repository".into(),
            landing_url: format!("https://github.com/{name}"),
            summary: clean(as_str(r, "description"), MAX_SUMMARY_CHARS),
            licence_raw: clean(spdx, 64),
            files,
            flags: Vec::new(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_recorded_search() {
        let items = parse_search(include_str!("../../tests/fixtures/github_search.json")).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "openimages/dataset");
        assert_eq!(items[0].licence_raw, "Apache-2.0");
        assert_eq!(items[1].licence_raw, "");
        assert!(items[0].files[0]
            .url
            .starts_with("https://raw.githubusercontent.com/openimages/dataset/"));
        assert!(!full_name_ok("a/b/c") && full_name_ok("a/b"));
        assert!(!full_name_ok("../b"));
    }
}
