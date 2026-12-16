//! GitHub repository pages: folder and file links from the page's embedded JSON.
//!
//! Purpose: GitHub draws a repository's file list with a script, and its page carries the list as JSON in
//! `<script type="application/json" ...>` blocks (`"path"` + `"contentType": "directory" | "file"`, and the
//! branch in `"refInfo": {"name": ...}` or `"defaultBranch"`). The HTML extractor drops scripts, so a crawl that
//! only follows `<a href>` can miss every folder and learn the whole repository into one category (PC run
//! SL-PC-2, 2026-12-12). This module turns those JSON entries into `/<owner>/<repo>/tree|blob/<branch>/<path>`
//! links; the learner then passes each one through the same scope and SSRF checks as any other link.
//!
//! Inputs: the page body (untrusted, from the network) and the site's path prefix (from the ledger).
//! Output: relative links (strings), at most [`MAX_LINKS`].
//! Trust boundary: untrusted page content in; nothing is fetched or executed here.
//!
//! Security controls:
//! - JSON is parsed with serde_json (data only, no code; its default recursion limit of 128 applies), from
//!   at most [`MAX_SCRIPTS`] blocks of at most [`MAX_SCRIPT_BYTES`] each, and the walk is depth-capped
//!   (CWE-400, CWE-674).
//! - Paths and branch names are checked with an allow-list (no `..`, no empty or control-character segments,
//!   bounded length) and every segment is percent-encoded, so a crafted entry cannot leave the repository's
//!   prefix or inject a query or fragment (CWE-22, CWE-20). Scope and host checks still run in the learner
//!   (CWE-918).
//!
//! Dependencies: serde_json (workspace pin; already used by this crate).

use serde_json::Value;

/// Most links returned for one page.
pub const MAX_LINKS: usize = 2_000;
/// Most JSON blocks read from one page.
const MAX_SCRIPTS: usize = 16;
/// Largest JSON block read.
const MAX_SCRIPT_BYTES: usize = 8 * 1024 * 1024;
/// Deepest JSON nesting walked.
const MAX_DEPTH: usize = 48;
/// Longest repository path or branch name accepted.
const MAX_PATH: usize = 1_024;

/// Folder and file links of a GitHub repository page.
///
/// * `body`: the page HTML (untrusted).
/// * `prefix`: the site's path prefix, `/<owner>/<repo>`.
///
/// Returns links like `/<owner>/<repo>/tree/<branch>/<folder>` and `.../blob/<branch>/<file>`; an empty
/// list when the page has no such JSON or no branch name.
///
/// Security: see the module header; the result is untrusted input for the learner's scope check.
pub fn embedded_tree_links(body: &str, prefix: &str) -> Vec<String> {
    let mut branch: Option<String> = None;
    let mut items: Vec<(String, bool)> = Vec::new();
    for json in json_scripts(body) {
        let Ok(v) = serde_json::from_str::<Value>(json) else {
            continue;
        };
        walk(&v, 0, &mut branch, &mut items);
        if items.len() >= MAX_LINKS {
            break;
        }
    }
    let Some(branch) = branch.filter(|b| valid_path(b)) else {
        return Vec::new();
    };
    let prefix = prefix.trim_end_matches('/');
    let mut out = Vec::new();
    for (path, is_dir) in items {
        if !valid_path(&path) {
            continue;
        }
        let kind = if is_dir { "tree" } else { "blob" };
        let link = format!(
            "{prefix}/{kind}/{}/{}",
            encode_path(&branch),
            encode_path(&path)
        );
        if !out.contains(&link) {
            out.push(link);
        }
        if out.len() >= MAX_LINKS {
            break;
        }
    }
    out
}

/// Contents of `<script type="application/json" ...>` blocks (bounded count and size).
fn json_scripts(body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let lower = body.to_ascii_lowercase();
    let mut from = 0;
    while out.len() < MAX_SCRIPTS {
        let Some(open) = lower[from..].find("<script").map(|i| i + from) else {
            break;
        };
        let Some(tag_end) = lower[open..].find('>').map(|i| i + open) else {
            break;
        };
        let tag = &lower[open..tag_end];
        let Some(close) = lower[tag_end..].find("</script").map(|i| i + tag_end) else {
            break;
        };
        from = close + 8;
        if !tag.contains("application/json") {
            continue;
        }
        let content = &body[tag_end + 1..close];
        if content.len() <= MAX_SCRIPT_BYTES {
            out.push(content.trim());
        }
    }
    out
}

/// Collects the branch name and `(path, is_directory)` entries, depth-capped.
fn walk(v: &Value, depth: usize, branch: &mut Option<String>, items: &mut Vec<(String, bool)>) {
    if depth > MAX_DEPTH || items.len() >= MAX_LINKS {
        return;
    }
    match v {
        Value::Object(m) => {
            if branch.is_none() {
                if let Some(Value::Object(r)) = m.get("refInfo") {
                    if let Some(Value::String(n)) = r.get("name") {
                        *branch = Some(n.clone());
                    }
                }
            }
            if branch.is_none() {
                if let Some(Value::String(n)) = m.get("defaultBranch") {
                    *branch = Some(n.clone());
                }
            }
            if let (Some(Value::String(p)), Some(Value::String(t))) =
                (m.get("path"), m.get("contentType"))
            {
                match t.as_str() {
                    "directory" => items.push((p.clone(), true)),
                    "file" => items.push((p.clone(), false)),
                    _ => {}
                }
            }
            for x in m.values() {
                walk(x, depth + 1, branch, items);
            }
        }
        Value::Array(a) => {
            for x in a {
                walk(x, depth + 1, branch, items);
            }
        }
        _ => {}
    }
}

/// Allow-list for a repository path or branch: bounded, no control characters, no `.`/`..` or empty segments.
fn valid_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PATH
        && !p.chars().any(|c| c.is_control())
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
}

/// Percent-encodes each segment (RFC 3986 unreserved characters kept), keeping `/` between segments.
fn encode_path(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    for (i, seg) in p.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        for b in seg.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = r#"<html><head><title>o/r</title></head><body>
<script type="application/json" data-target="react-app.embeddedData">{"payload":{"refInfo":{"name":"main"},
"tree":{"items":[{"name":"docs","path":"docs","contentType":"directory"},
{"name":"README.md","path":"README.md","contentType":"file"},
{"name":"bad","path":"../../evil","contentType":"directory"},
{"name":"q","path":"a?b#c","contentType":"file"},
{"name":"sub","path":"src/my dir","contentType":"directory"},
{"name":"x","path":"sub","contentType":"submodule"}]}}}</script>
<script>var notJson = {"path":"x","contentType":"file"};</script></body></html>"#;

    #[test]
    fn links_from_embedded_tree() {
        let l = embedded_tree_links(PAGE, "/o/r");
        assert_eq!(
            l,
            vec![
                "/o/r/tree/main/docs",
                "/o/r/blob/main/README.md",
                "/o/r/blob/main/a%3Fb%23c",
                "/o/r/tree/main/src/my%20dir",
            ]
        );
    }

    #[test]
    fn no_branch_no_links_and_garbage_is_ignored() {
        assert!(embedded_tree_links(
            r#"<script type="application/json">{"path":"docs","contentType":"directory"}</script>"#,
            "/o/r"
        )
        .is_empty());
        assert!(embedded_tree_links(
            r#"<script type="application/json">{not json</script>"#,
            "/o/r"
        )
        .is_empty());
        assert!(embedded_tree_links("<script type=\"application/json\">", "/o/r").is_empty());
        // Branch with a traversal segment is refused.
        assert!(embedded_tree_links(
            r#"<script type="application/json">{"defaultBranch":"..","x":{"path":"docs","contentType":"directory"}}</script>"#,
            "/o/r"
        )
        .is_empty());
    }
}
