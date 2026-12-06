//! File: claude-rust/core/src/github.rs
//!
//! Purpose: GitHub repository support for the Develop tab (owner request 2026-12-06, plan DEV-25), in the spirit of
//! Claude's "Add from GitHub": a project lists repositories (`owner/name`), the person browses a repository's files
//! and adds some of them to a chat as context. This module holds the pure rules: what a repository name, a branch
//! or tag and a file path may look like, the fixed GitHub REST addresses built from them, and the parsers for
//! GitHub's answers. The bridge (develop_bridge.rs, `github.*` methods) does the requests and the key lookup.
//! Inputs: repository names, refs and paths from the window (untrusted); GitHub's JSON answers (untrusted).
//! Outputs: checked addresses; small JSON values for the window (repository facts, a capped file list, file text).
//! Trust boundary: the app talks only to `https://api.github.com`; an optional token (the stored key
//! `GITHUB_TOKEN`, read-only fine-grained token recommended) is sent only there.
//!
//! Security controls:
//! - Allow-list patterns for owner, repository, ref and path; `..`, absolute paths, backslashes and control
//!   characters are refused; every path segment is percent-encoded into the address (CWE-20, CWE-22, CWE-918).
//! - Fixed host `api.github.com`, https only, no redirects (the shared fetcher, crate::catalog_search), so neither
//!   the token nor the request can be steered elsewhere (CWE-918, CWE-601, CWE-522).
//! - Caps: 5,000 tree entries returned, files up to 512 KiB, answers up to 8 MiB; binary files (NUL bytes) are
//!   refused rather than shown (CWE-400, CWE-20).
//! - File text is returned as data; the window fences it before a model sees it (lib/develop fileBlock; OWASP LLM01).
//!
//! Dependencies: base64 (workspace, decoding GitHub's `content` field), url (percent-encoding), serde_json.

use std::sync::LazyLock;

use base64::Engine;
use regex::Regex;
use serde_json::{json, Value};

/// The only host the app sends GitHub requests to.
pub const API: &str = "https://api.github.com";
/// The stored key the app uses for GitHub when it exists (Settings › Keys).
pub const TOKEN_NAME: &str = "GITHUB_TOKEN";
/// Most entries of a file list returned to the window.
pub const MAX_TREE_ENTRIES: usize = 5_000;
/// Largest file the app reads.
pub const MAX_FILE_BYTES: usize = 512 * 1024;
/// Largest GitHub answer read.
pub const MAX_REPLY_BYTES: usize = 8 * 1024 * 1024;
/// Most repositories a project lists.
pub const MAX_REPOS: usize = 16;

static REPO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$").expect("static pattern")
});
static REF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._/-]{1,100}$").expect("static pattern"));
static SEGMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._@+=, ()\[\]-]{1,200}$").expect("static pattern"));

/// Checks `owner/name` and returns it unchanged.
/// @errors a short message for the window.
pub fn check_repo(raw: &str) -> Result<String, &'static str> {
    let r = raw.trim();
    // SECURITY: allow-list; a name of only dots would address the parent route (CWE-22).
    if !REPO_RE.is_match(r) || r.split('/').nth(1).is_some_and(|n| n.chars().all(|c| c == '.')) {
        return Err("Name a repository as owner/name, for example rust-lang/rust.");
    }
    Ok(r.to_string())
}

/// Checks a branch, tag or commit name (empty = the default branch).
pub fn check_ref(raw: &str) -> Result<String, &'static str> {
    let r = raw.trim();
    if r.is_empty() {
        return Ok(String::new());
    }
    if !REF_RE.is_match(r) || r.contains("..") || r.starts_with('/') || r.ends_with('/') {
        return Err("That branch or tag name is not allowed.");
    }
    Ok(r.to_string())
}

/// Checks a file path inside the repository: relative, `/`-separated, no `..`.
pub fn check_path(raw: &str) -> Result<String, &'static str> {
    let p = raw.trim();
    if p.is_empty() || p.len() > 1_024 || p.starts_with('/') || p.contains('\\') {
        return Err("Pick a file inside the repository.");
    }
    for seg in p.split('/') {
        // SECURITY: no traversal and no odd characters in any segment (CWE-22, CWE-20).
        if seg == "." || seg == ".." || !SEGMENT_RE.is_match(seg) {
            return Err("Pick a file inside the repository.");
        }
    }
    Ok(p.to_string())
}

fn enc(seg: &str) -> String {
    url::form_urlencoded::byte_serialize(seg.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// `GET /repos/{owner}/{name}`.
pub fn repo_url(repo: &str) -> String {
    let (o, n) = repo.split_once('/').unwrap_or((repo, ""));
    format!("{API}/repos/{}/{}", enc(o), enc(n))
}

/// `GET /repos/{owner}/{name}/git/trees/{ref}?recursive=1`.
pub fn tree_url(repo: &str, git_ref: &str) -> String {
    let r: Vec<String> = git_ref.split('/').map(enc).collect();
    format!("{}/git/trees/{}?recursive=1", repo_url(repo), r.join("/"))
}

/// `GET /repos/{owner}/{name}/contents/{path}?ref={ref}`.
pub fn file_url(repo: &str, path: &str, git_ref: &str) -> String {
    let p: Vec<String> = path.split('/').map(enc).collect();
    let mut u = format!("{}/contents/{}", repo_url(repo), p.join("/"));
    if !git_ref.is_empty() {
        u.push_str(&format!("?ref={}", enc(git_ref)));
    }
    u
}

/// True when `url` is a GitHub API address this module built (checked again right before a request).
pub fn is_api_url(url: &str) -> bool {
    url.starts_with(&format!("{API}/repos/"))
}

fn short(v: &Value, key: &str, max: usize) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Reads a repository answer: `{fullName, description, defaultBranch, private, htmlUrl}`.
pub fn parse_repo(text: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(text).ok()?;
    let full = short(&v, "full_name", 140);
    check_repo(&full).ok()?;
    let branch = check_ref(&short(&v, "default_branch", 100)).ok()?;
    Some(json!({
        "fullName": full,
        "description": short(&v, "description", 300),
        "defaultBranch": branch,
        "private": v.get("private").and_then(Value::as_bool).unwrap_or(false),
        // Rebuilt from the checked name, never taken from the answer (CWE-601).
        "htmlUrl": format!("https://github.com/{full}"),
    }))
}

/// Reads a tree answer: files only (`blob`), checked paths, capped; `truncated` when GitHub or the cap cut it.
pub fn parse_tree(text: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(text).ok()?;
    let list = v.get("tree")?.as_array()?;
    let mut files = Vec::new();
    let mut truncated = v.get("truncated").and_then(Value::as_bool).unwrap_or(false);
    for e in list {
        if e.get("type").and_then(Value::as_str) != Some("blob") {
            continue;
        }
        let Some(path) = e.get("path").and_then(Value::as_str) else {
            continue;
        };
        if check_path(path).is_err() {
            continue;
        }
        if files.len() >= MAX_TREE_ENTRIES {
            truncated = true;
            break;
        }
        let size = e.get("size").and_then(Value::as_u64).unwrap_or(0);
        files.push(json!({ "path": path, "size": size }));
    }
    Some(json!({ "files": files, "truncated": truncated }))
}

/// Reads a contents answer for one file and returns its text.
/// @errors a short message (directory, too large, binary, not base64).
pub fn parse_file(text: &str) -> Result<Value, &'static str> {
    let v: Value = serde_json::from_str(text).map_err(|_| "GitHub's answer was not readable.")?;
    if v.is_array() || v.get("type").and_then(Value::as_str) != Some("file") {
        return Err("That is a folder, not a file.");
    }
    let size = v.get("size").and_then(Value::as_u64).unwrap_or(0) as usize;
    if size > MAX_FILE_BYTES {
        return Err("The file is larger than 512 KiB.");
    }
    if v.get("encoding").and_then(Value::as_str) != Some("base64") {
        return Err("GitHub did not send the file's content.");
    }
    let b64: String = v
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| "GitHub's answer was not readable.")?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err("The file is larger than 512 KiB.");
    }
    // SECURITY: binary files are refused rather than shown or sent to a model (CWE-20).
    if bytes.contains(&0) {
        return Err("That file is binary; only text files can be added.");
    }
    let path = short(&v, "path", 1_024);
    Ok(json!({
        "path": path,
        "size": bytes.len(),
        "text": String::from_utf8_lossy(&bytes),
    }))
}

/// Checks a project's repository list (person-only board field).
pub fn check_repo_list(v: &Value) -> Result<Vec<String>, String> {
    let arr = v.as_array().ok_or("repos must be a list.")?;
    if arr.len() > MAX_REPOS {
        return Err(format!("At most {MAX_REPOS} repositories."));
    }
    let mut out: Vec<String> = Vec::new();
    for x in arr {
        let s = x.as_str().ok_or("Each repository is owner/name or host/owner/name.")?;
        // GitHub `owner/name`, or another server's `host/path` (crate::forge, GitHub alternatives).
        let r = crate::forge::check_any_repo(s).map_err(str::to_string)?;
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&r)) {
            out.push(r);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_refs_and_paths_are_allow_listed() {
        assert!(check_repo("rust-lang/rust").is_ok());
        assert!(check_repo("a/b.c_d-e").is_ok());
        for bad in ["rust", "/x/y", "a/../b", "a/b/c", "a/..", "-a/b", "a/b?x=1", "a /b", "a/b#x", "a/%2e%2e"] {
            assert!(check_repo(bad).is_err(), "{bad}");
        }
        assert_eq!(check_ref("").unwrap(), "");
        assert!(check_ref("feature/x-1").is_ok());
        for bad in ["a..b", "/main", "main/", "ma in", "x?y"] {
            assert!(check_ref(bad).is_err(), "{bad}");
        }
        assert!(check_path("src/lib.rs").is_ok());
        for bad in ["", "/etc/passwd", "../x", "a/../b", "a\\b", "a//b", "a/./b", "a/b\u{202e}"] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn addresses_stay_on_the_api_host() {
        assert_eq!(repo_url("o/n"), "https://api.github.com/repos/o/n");
        assert_eq!(tree_url("o/n", "feature/x"), "https://api.github.com/repos/o/n/git/trees/feature/x?recursive=1");
        assert_eq!(file_url("o/n", "docs/A B.md", "v1.0"), "https://api.github.com/repos/o/n/contents/docs/A%20B.md?ref=v1.0");
        assert!(is_api_url(&file_url("o/n", "x", "")));
        assert!(!is_api_url("https://api.github.com.evil.test/repos/o/n"));
    }

    #[test]
    fn answers_are_parsed_and_capped() {
        let r = parse_repo(r#"{"full_name":"o/n","description":"d","default_branch":"main","private":true,"html_url":"https://evil.test"}"#).unwrap();
        assert_eq!(r["htmlUrl"], "https://github.com/o/n");
        assert_eq!(r["defaultBranch"], "main");
        let t = parse_tree(r#"{"tree":[{"path":"a.rs","type":"blob","size":3},{"path":"src","type":"tree"},{"path":"../x","type":"blob"}],"truncated":false}"#).unwrap();
        assert_eq!(t["files"].as_array().unwrap().len(), 1);
        let f = parse_file(&format!(r#"{{"type":"file","path":"a.rs","size":5,"encoding":"base64","content":"{}"}}"#, base64::engine::general_purpose::STANDARD.encode("hello"))).unwrap();
        assert_eq!(f["text"], "hello");
        let bin = base64::engine::general_purpose::STANDARD.encode([0u8, 1, 2]);
        assert!(parse_file(&format!(r#"{{"type":"file","path":"x","size":3,"encoding":"base64","content":"{bin}"}}"#)).is_err());
        assert!(parse_file(r#"[{"type":"file"}]"#).is_err());
        assert!(parse_file(r#"{"type":"file","size":999999999,"encoding":"base64","content":""}"#).is_err());
        assert_eq!(check_repo_list(&json!(["o/n", "O/N", "x/y"])).unwrap(), vec!["o/n", "x/y"]);
    }
}
