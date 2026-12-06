//! File: claude-rust/core/src/forge.rs
//!
//! Purpose: GitHub alternatives for Develop's repositories (owner request 2026-12-06: "open source GitHub
//! alternatives"): GitLab (gitlab.com or self-hosted) and Gitea / Forgejo (Codeberg, gitea.com or self-hosted).
//! A project lists such a repository as `<host>/<path>`, for example `codeberg.org/forgejo/forgejo` or
//! `gitlab.com/gitlab-org/gitlab-runner`; plain `owner/name` stays GitHub (crate::github). This module holds the
//! pure rules: repository names, which server a host is, the fixed API addresses built from checked parts, and
//! the parsers for the answers. The bridge (github_bridge.rs, the same `github.*` methods) does the requests.
//! Inputs: repository names, refs and paths from the window (untrusted); forge JSON answers (untrusted).
//! Outputs: checked addresses; the same small JSON values crate::github returns (repo facts, file list, file text).
//! Trust boundary: requests go only to the three known public hosts (gitlab.com, codeberg.org, gitea.com) or to a
//! self-hosted server the person saved under Connections (kind `gitlab` or `gitea`, its https address checked by
//! crate::connections::check_base_url). A token goes only to its own server: the stored keys `GITLAB_TOKEN`,
//! `CODEBERG_TOKEN`, `GITEA_TOKEN` for the public hosts, the connection's own key for a self-hosted one.
//!
//! Security controls:
//! - Allow-list patterns for host names and path segments; refs and file paths use crate::github's checks; every
//!   segment is percent-encoded into the address (CWE-20, CWE-22, CWE-918).
//! - https only, no redirects (the shared fetcher); the address is checked against the server's API root again
//!   right before the request (CWE-918, CWE-601, CWE-522).
//! - Caps: 5,000 files listed (GitLab: at most 50 pages of 100), files up to 512 KiB, binary refused (CWE-400).
//! - File text is returned as data; the window fences it (lib/develop fileBlock; OWASP LLM01).
//!
//! Dependencies: crate::github (shared checks and parsers), url, regex, serde_json.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::github::{check_path, check_ref, MAX_FILE_BYTES, MAX_TREE_ENTRIES};

/// Which API a server speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgeKind {
    /// GitLab REST v4.
    Gitlab,
    /// Gitea / Forgejo REST v1 (GitHub-shaped answers).
    Gitea,
}

/// Public hosts that need no saved connection: (host, API kind, stored key name).
pub const KNOWN_HOSTS: [(&str, ForgeKind, &str); 3] = [
    ("gitlab.com", ForgeKind::Gitlab, "GITLAB_TOKEN"),
    ("codeberg.org", ForgeKind::Gitea, "CODEBERG_TOKEN"),
    ("gitea.com", ForgeKind::Gitea, "GITEA_TOKEN"),
];

/// GitLab pages read for one file list (100 entries a page).
pub const MAX_GITLAB_PAGES: u32 = 50;

static HOST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?::[0-9]{1,5})?$").expect("static pattern")
});
static SEG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,100}$").expect("static pattern"));

/// A repository on a non-GitHub server: `host` (lower case, may carry a port) and the path on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeRepo {
    pub host: String,
    pub path: String,
}

/// Splits `<host>/<path>`. Returns None for a plain `owner/name` (GitHub) or `github.com/...` (GitHub too; the
/// caller strips that host). Path: 2 to 6 segments (GitLab subgroups), each allow-listed and not only dots.
/// @errors a short message for the window.
pub fn split(raw: &str) -> Result<Option<ForgeRepo>, &'static str> {
    const MSG: &str = "Name a repository as owner/name (GitHub) or host/owner/name, for example codeberg.org/forgejo/forgejo.";
    let r = raw.trim().trim_end_matches('/').trim_end_matches(".git");
    let r = r.strip_prefix("https://").unwrap_or(r);
    let Some((first, rest)) = r.split_once('/') else { return Err(MSG) };
    if !first.contains('.') {
        return Ok(None);
    }
    let host = first.to_ascii_lowercase();
    if host == "github.com" || host == "www.github.com" {
        return Ok(None);
    }
    if !HOST_RE.is_match(&host) {
        return Err(MSG);
    }
    let segs: Vec<&str> = rest.split('/').collect();
    // SECURITY: allow-listed segments, none made of dots only, so the path cannot climb routes (CWE-22).
    if !(2..=6).contains(&segs.len()) || segs.iter().any(|s| !SEG_RE.is_match(s) || s.chars().all(|c| c == '.')) {
        return Err(MSG);
    }
    Ok(Some(ForgeRepo { host, path: segs.join("/") }))
}

/// Normalised repository name for the board: `owner/name` for GitHub, `host/path` otherwise.
pub fn check_any_repo(raw: &str) -> Result<String, &'static str> {
    let r = raw.trim();
    match split(r)? {
        Some(f) => Ok(format!("{}/{}", f.host, f.path)),
        None => {
            let gh = r.strip_prefix("https://").unwrap_or(r);
            let gh = gh.strip_prefix("github.com/").or_else(|| gh.strip_prefix("www.github.com/")).unwrap_or(gh);
            crate::github::check_repo(gh.trim_end_matches('/').trim_end_matches(".git"))
        }
    }
}

/// The known public host entry, if any.
pub fn known(host: &str) -> Option<(ForgeKind, &'static str)> {
    KNOWN_HOSTS.iter().find(|(h, _, _)| *h == host).map(|(_, k, t)| (*k, *t))
}

/// The API root for a server: `https://<host>/api/v4` (GitLab) or `/api/v1` (Gitea/Forgejo). `base` is the
/// server's checked https address (a known host, or a saved connection's address, which may carry a sub-path).
pub fn api_root(base: &str, kind: ForgeKind) -> String {
    let b = base.trim_end_matches('/');
    match kind {
        ForgeKind::Gitlab => format!("{b}/api/v4"),
        ForgeKind::Gitea => format!("{b}/api/v1"),
    }
}

fn enc(seg: &str) -> String {
    url::form_urlencoded::byte_serialize(seg.as_bytes()).collect::<String>().replace('+', "%20")
}

fn enc_path(p: &str) -> String {
    p.split('/').map(enc).collect::<Vec<_>>().join("/")
}

/// Repository facts address.
pub fn repo_url(api: &str, kind: ForgeKind, path: &str) -> String {
    match kind {
        // GitLab takes the whole namespaced path as one encoded id (`/` becomes %2F).
        ForgeKind::Gitlab => format!("{api}/projects/{}", enc(path)),
        ForgeKind::Gitea => format!("{api}/repos/{}", enc_path(path)),
    }
}

/// File list address (`page` counts from 1). Gitea/Forgejo answer in one page up to the server's cap and set
/// `truncated` when it cut the list.
pub fn tree_url(api: &str, kind: ForgeKind, path: &str, git_ref: &str, page: u32) -> String {
    match kind {
        ForgeKind::Gitlab => format!(
            "{}/repository/tree?recursive=true&per_page=100&page={page}&ref={}",
            repo_url(api, kind, path),
            enc(git_ref)
        ),
        ForgeKind::Gitea => format!(
            "{}/git/trees/{}?recursive=true&per_page=10000&page={page}",
            repo_url(api, kind, path),
            enc(git_ref)
        ),
    }
}

/// One file's address: GitLab's raw file route, Gitea's GitHub-shaped contents route.
pub fn file_url(api: &str, kind: ForgeKind, path: &str, file: &str, git_ref: &str) -> String {
    match kind {
        ForgeKind::Gitlab => {
            let mut u = format!("{}/repository/files/{}/raw", repo_url(api, kind, path), enc(file));
            if !git_ref.is_empty() {
                u.push_str(&format!("?ref={}", enc(git_ref)));
            }
            u
        }
        ForgeKind::Gitea => {
            let mut u = format!("{}/contents/{}", repo_url(api, kind, path), enc_path(file));
            if !git_ref.is_empty() {
                u.push_str(&format!("?ref={}", enc(git_ref)));
            }
            u
        }
    }
}

fn short(v: &Value, key: &str, max: usize) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Reads a repository answer into `{fullName, description, defaultBranch, private, htmlUrl}`. The full name and
/// link are rebuilt from the checked request, never taken from the answer (CWE-601).
pub fn parse_repo(text: &str, kind: ForgeKind, repo: &ForgeRepo) -> Option<Value> {
    let v: Value = serde_json::from_str(text).ok()?;
    let branch = check_ref(&short(&v, "default_branch", 100)).ok()?;
    let private = match kind {
        ForgeKind::Gitlab => short(&v, "visibility", 20) != "public",
        ForgeKind::Gitea => v.get("private").and_then(Value::as_bool).unwrap_or(false),
    };
    Some(json!({
        "fullName": format!("{}/{}", repo.host, repo.path),
        "description": short(&v, "description", 300),
        "defaultBranch": branch,
        "private": private,
        "htmlUrl": format!("https://{}/{}", repo.host, repo.path),
    }))
}

/// Reads one GitLab tree page: files (`blob`) with checked paths. Returns (files, entries on the page).
pub fn parse_gitlab_tree_page(text: &str) -> Option<(Vec<Value>, usize)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let list = v.as_array()?;
    let files = list
        .iter()
        .filter(|e| e.get("type").and_then(Value::as_str) == Some("blob"))
        .filter_map(|e| e.get("path").and_then(Value::as_str))
        .filter(|p| check_path(p).is_ok())
        // GitLab's tree does not give sizes.
        .map(|p| json!({ "path": p, "size": 0 }))
        .collect();
    Some((files, list.len()))
}

/// Joins GitLab pages into the `{files, truncated}` shape, capped at [`MAX_TREE_ENTRIES`].
pub fn cap_files(mut files: Vec<Value>, more: bool) -> Value {
    let truncated = more || files.len() > MAX_TREE_ENTRIES;
    files.truncate(MAX_TREE_ENTRIES);
    json!({ "files": files, "truncated": truncated })
}

/// Reads a GitLab raw file answer: refuses large or binary files (CWE-400, CWE-20).
pub fn parse_raw_file(path: &str, bytes: &str) -> Result<Value, &'static str> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err("The file is larger than 512 KiB.");
    }
    if bytes.contains('\0') {
        return Err("That file is binary; only text files can be added.");
    }
    Ok(json!({ "path": path, "size": bytes.len(), "text": bytes }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_split_into_github_or_another_host() {
        assert_eq!(split("rust-lang/rust").unwrap(), None);
        assert_eq!(split("github.com/rust-lang/rust").unwrap(), None);
        assert_eq!(
            split("https://Codeberg.org/forgejo/forgejo.git").unwrap(),
            Some(ForgeRepo { host: "codeberg.org".into(), path: "forgejo/forgejo".into() })
        );
        assert_eq!(split("gitlab.com/a/b/c/d").unwrap().unwrap().path, "a/b/c/d");
        assert_eq!(check_any_repo("https://github.com/o/n").unwrap(), "o/n");
        assert_eq!(check_any_repo("git.example.org:3000/me/app").unwrap(), "git.example.org:3000/me/app");
        for bad in ["codeberg.org/onlyone", "codeberg.org/../x", "codeberg.org/a/..", "evil host.org/a/b", "x.org/a/b/c/d/e/f/g", "codeberg.org/a/b?x=1"] {
            assert!(check_any_repo(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses_are_built_from_checked_parts() {
        let gl = api_root("https://gitlab.com", ForgeKind::Gitlab);
        assert_eq!(repo_url(&gl, ForgeKind::Gitlab, "g/sub/p"), "https://gitlab.com/api/v4/projects/g%2Fsub%2Fp");
        assert_eq!(
            tree_url(&gl, ForgeKind::Gitlab, "g/p", "main", 2),
            "https://gitlab.com/api/v4/projects/g%2Fp/repository/tree?recursive=true&per_page=100&page=2&ref=main"
        );
        assert_eq!(
            file_url(&gl, ForgeKind::Gitlab, "g/p", "docs/A B.md", "v1"),
            "https://gitlab.com/api/v4/projects/g%2Fp/repository/files/docs%2FA%20B.md/raw?ref=v1"
        );
        let ge = api_root("https://codeberg.org", ForgeKind::Gitea);
        assert_eq!(file_url(&ge, ForgeKind::Gitea, "o/n", "a/b.rs", ""), "https://codeberg.org/api/v1/repos/o/n/contents/a/b.rs");
        assert_eq!(known("codeberg.org"), Some((ForgeKind::Gitea, "CODEBERG_TOKEN")));
        assert_eq!(known("evil.test"), None);
    }

    #[test]
    fn answers_are_parsed_and_capped() {
        let r = ForgeRepo { host: "gitlab.com".into(), path: "g/p".into() };
        let v = parse_repo(r#"{"default_branch":"main","visibility":"public","web_url":"https://evil.test"}"#, ForgeKind::Gitlab, &r).unwrap();
        assert_eq!(v["htmlUrl"], "https://gitlab.com/g/p");
        assert_eq!(v["private"], false);
        let (files, n) = parse_gitlab_tree_page(r#"[{"type":"tree","path":"src"},{"type":"blob","path":"src/a.rs"},{"type":"blob","path":"../x"}]"#).unwrap();
        assert_eq!((files.len(), n), (1, 3));
        assert_eq!(cap_files(vec![json!({}); MAX_TREE_ENTRIES + 1], false)["truncated"], true);
        assert!(parse_raw_file("a", "x\0y").is_err());
        assert_eq!(parse_raw_file("a.md", "hi").unwrap()["size"], 2);
    }
}
