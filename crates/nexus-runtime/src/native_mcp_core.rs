//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/native_mcp_core.rs
// Purpose: NMCP-04 (U37) — clean-room core native Rust MCP tool pack handlers:
//          allow-listed filesystem read, ignore-aware bounded search, HTML-to-
//          Markdown converter (`markitdown`-style token saver), secret-skipping
//          repo packer (`repomix`-style), SELECT-only SQL guard, and strict
//          SSRF URL validator (`fetch`).
// Inputs/Outputs: Untrusted paths, search needles, HTML, SQL text, and URLs
//                 -> bounded outputs or fail-closed errors (no outbound I/O).
// Trust Boundaries: LLM-generated tool arguments, untrusted workspace files,
//                   HTML documents, SQL strings, and remote fetch URLs.
// Security Controls:
//   - NIST SP 800-53 AC-3, SC-7, SI-10 / OWASP ASVS V5.1, V12.3.
//   - CWE-22 / CWE-59: canonicalized root prefix check defeating `..` and
//     escaping symlinks.
//   - CWE-79: strips `<script>`, `<style>`, comments, and control chars.
//   - CWE-89: SQL guard allows only single SELECT/WITH/EXPLAIN statements.
//   - CWE-200: repo packer skips `.env`, private keys, and credential files.
//   - CWE-400: strict byte, file, match, and token caps.
//   - CWE-918: SSRF guard blocks loopback, RFC1918, link-local, metadata,
//     userinfo, non-http(s) schemes, and `.local`/`.internal` hostnames.
// Dependencies: `serde`, `thiserror`, Rust standard library (zero new crates).
// =============================================================================

//! Core native Rust MCP tool handlers and adversarial guards (`NMCP-04`, `U37`).

use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Default maximum bytes returned from a single allow-listed file read (`CWE-400`).
pub const MAX_FS_READ_BYTES: usize = 512 * 1024;
/// Default maximum search matches returned (`CWE-400`).
pub const MAX_SEARCH_MATCHES: usize = 100;
/// Maximum HTML bytes converted per call (`CWE-400`).
pub const MAX_HTML_INPUT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum directory entries scanned during search/pack (`CWE-400`).
pub const MAX_WALK_FILES: usize = 5_000;

/// Directories always skipped (RSCode ignore-aware rule + `CCR-1`).
const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".cache",
    "contextGitIgnored",
];

/// Single search match returned by `fs_search_bounded`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub rel_path: String,
    pub line_no: usize,
    pub line: String,
}

/// Token-budgeted repository pack result (`repomix`-style).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPackResult {
    pub files_included: usize,
    pub files_skipped_secret_or_size: usize,
    pub estimated_tokens: usize,
    pub truncated: bool,
    pub content: String,
}

/// Fail-closed errors returned by the core native MCP tool pack.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NativeMcpCoreError {
    #[error("path `{0}` escapes allow-listed workspace root (CWE-22)")]
    PathTraversalDenied(String),
    #[error("file exceeds byte limit of {0} bytes (CWE-400)")]
    FileTooLarge(usize),
    #[error("invalid or empty input: {0}")]
    InvalidInput(&'static str),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("SQL statement rejected (read-only SELECT/WITH/EXPLAIN only): {0}")]
    SqlWriteOrUnsafeDenied(&'static str),
    #[error("URL rejected by SSRF guard (CWE-918): {0}")]
    SsrfBlocked(&'static str),
}

fn is_secret_filename(name: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    lc == ".env"
        || lc.starts_with(".env.")
        || lc.ends_with(".pem")
        || lc.ends_with(".key")
        || lc.ends_with(".p12")
        || lc.ends_with(".pfx")
        || lc == "id_rsa"
        || lc == "id_ed25519"
        || lc == "credentials.json"
        || lc == ".npmrc"
}

fn validate_rel_syntax(rel_path: &str) -> Result<PathBuf, NativeMcpCoreError> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(NativeMcpCoreError::PathTraversalDenied(
            rel_path.to_string(),
        ));
    }
    let p = Path::new(rel_path);
    if p.is_absolute() {
        return Err(NativeMcpCoreError::PathTraversalDenied(
            rel_path.to_string(),
        ));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(s) => clean.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(NativeMcpCoreError::PathTraversalDenied(
                    rel_path.to_string(),
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(NativeMcpCoreError::PathTraversalDenied(
            rel_path.to_string(),
        ));
    }
    Ok(clean)
}

/// Resolves `rel_path` strictly inside canonicalized `root` (defeating `..` and symlink escapes).
pub fn resolve_allowlisted_path(
    root: &Path,
    rel_path: &str,
) -> Result<PathBuf, NativeMcpCoreError> {
    let clean = validate_rel_syntax(rel_path)?;
    let canon_root = root
        .canonicalize()
        .map_err(|e| NativeMcpCoreError::Io(e.to_string()))?;
    let joined = canon_root.join(clean);
    let canon_target = joined
        .canonicalize()
        .map_err(|e| NativeMcpCoreError::Io(e.to_string()))?;
    // SECURITY: enforce canonicalized prefix containment so symlinks cannot escape (`CWE-22`, `CWE-59`).
    if !canon_target.starts_with(&canon_root) {
        return Err(NativeMcpCoreError::PathTraversalDenied(
            rel_path.to_string(),
        ));
    }
    Ok(canon_target)
}

/// Reads a UTF-8 file strictly inside `root`, refusing secret filenames and files over `max_bytes`.
pub fn fs_read_allowlisted(
    root: &Path,
    rel_path: &str,
    max_bytes: usize,
) -> Result<String, NativeMcpCoreError> {
    let cap = max_bytes.clamp(1, MAX_FS_READ_BYTES);
    let target = resolve_allowlisted_path(root, rel_path)?;
    if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
        if is_secret_filename(name) {
            // SECURITY: never expose local credential files via MCP fs read (`CWE-200`).
            return Err(NativeMcpCoreError::PathTraversalDenied(
                rel_path.to_string(),
            ));
        }
    }
    let meta = fs::metadata(&target).map_err(|e| NativeMcpCoreError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(NativeMcpCoreError::InvalidInput(
            "target is not a regular file",
        ));
    }
    if meta.len() > cap as u64 {
        return Err(NativeMcpCoreError::FileTooLarge(cap));
    }
    let bytes = fs::read(&target).map_err(|e| NativeMcpCoreError::Io(e.to_string()))?;
    if bytes.len() > cap {
        return Err(NativeMcpCoreError::FileTooLarge(cap));
    }
    String::from_utf8(bytes)
        .map_err(|_| NativeMcpCoreError::InvalidInput("file is not valid UTF-8"))
}

fn collect_files_bounded(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    if out.len() >= MAX_WALK_FILES {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for p in paths {
        if out.len() >= MAX_WALK_FILES {
            break;
        }
        let name = match p.file_name().and_then(|n| n.to_str()) {
            Some(s) => s,
            None => continue,
        };
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            if IGNORED_DIRS.contains(&name) {
                continue;
            }
            collect_files_bounded(root, &p, out);
        } else if p.is_file() && !is_secret_filename(name) && p.starts_with(root) {
            out.push(p);
        }
    }
}

/// Ignore-aware, secret-skipping, bounded literal search inside `root`.
pub fn fs_search_bounded(
    root: &Path,
    needle: &str,
    max_matches: usize,
    max_file_bytes: usize,
) -> Result<Vec<SearchHit>, NativeMcpCoreError> {
    if needle.is_empty() || needle.len() > 200 || needle.chars().any(|c| c.is_control()) {
        return Err(NativeMcpCoreError::InvalidInput("invalid search needle"));
    }
    let canon_root = root
        .canonicalize()
        .map_err(|e| NativeMcpCoreError::Io(e.to_string()))?;
    let hit_cap = max_matches.clamp(1, MAX_SEARCH_MATCHES);
    let file_cap = max_file_bytes.clamp(1, MAX_FS_READ_BYTES);
    let needle_lc = needle.to_ascii_lowercase();

    let mut files = Vec::new();
    collect_files_bounded(&canon_root, &canon_root, &mut files);

    let mut hits = Vec::new();
    for file in files {
        if hits.len() >= hit_cap {
            break;
        }
        if fs::metadata(&file).map(|m| m.len()).unwrap_or(u64::MAX) > file_cap as u64 {
            continue;
        }
        let text = match fs::read_to_string(&file) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let rel = file
            .strip_prefix(&canon_root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        for (idx, line) in text.lines().enumerate() {
            if line.to_ascii_lowercase().contains(&needle_lc) {
                let snippet: String = line.chars().take(240).collect();
                hits.push(SearchHit {
                    rel_path: rel.clone(),
                    line_no: idx + 1,
                    line: snippet,
                });
                if hits.len() >= hit_cap {
                    break;
                }
            }
        }
    }
    Ok(hits)
}

/// Clean-room `markitdown`-style HTML-to-Markdown stripper removing scripts, styles, comments, and control chars.
pub fn html_to_markdown(html: &str, max_chars: usize) -> Result<String, NativeMcpCoreError> {
    if html.len() > MAX_HTML_INPUT_BYTES {
        return Err(NativeMcpCoreError::FileTooLarge(MAX_HTML_INPUT_BYTES));
    }
    let cap = max_chars.clamp(1, 200_000);
    let lc = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len().min(cap));
    let mut i = 0usize;
    let bytes = html.as_bytes();

    while i < bytes.len() && out.chars().count() < cap {
        if lc[i..].starts_with("<!--") {
            if let Some(end) = lc[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        if lc[i..].starts_with("<script") {
            if let Some(end) = lc[i..].find("</script>") {
                i += end + 9;
                continue;
            }
            break;
        }
        if lc[i..].starts_with("<style") {
            if let Some(end) = lc[i..].find("</style>") {
                i += end + 8;
                continue;
            }
            break;
        }
        if bytes[i] == b'<' {
            if let Some(gt) = html[i..].find('>') {
                let tag = lc[i + 1..i + gt].trim();
                let name = tag.split_whitespace().next().unwrap_or("");
                match name {
                    "h1" => out.push_str("\n# "),
                    "h2" => out.push_str("\n## "),
                    "h3" => out.push_str("\n### "),
                    "li" => out.push_str("\n- "),
                    "p" | "/p" | "br" | "br/" | "/h1" | "/h2" | "/h3" | "/div" | "/li" => {
                        out.push('\n');
                    }
                    _ => {}
                }
                i += gt + 1;
                continue;
            }
        }
        let ch = html[i..].chars().next().unwrap_or(' ');
        if !ch.is_control() || ch == '\n' || ch == '\t' {
            out.push(ch);
        }
        i += ch.len_utf8();
    }

    let cleaned = out
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    let mut final_lines = Vec::new();
    let mut blank_run = 0usize;
    for line in cleaned.lines() {
        if line.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 {
                final_lines.push("");
            }
        } else {
            blank_run = 0;
            final_lines.push(line);
        }
    }
    Ok(final_lines.join("\n").trim().chars().take(cap).collect())
}

/// Clean-room `repomix`-style token-budgeted workspace packer skipping ignored dirs and secret files.
pub fn pack_repo_bounded(
    root: &Path,
    max_tokens: usize,
) -> Result<RepoPackResult, NativeMcpCoreError> {
    let token_cap = max_tokens.clamp(64, 128_000);
    let char_cap = token_cap * 4;
    let canon_root = root
        .canonicalize()
        .map_err(|e| NativeMcpCoreError::Io(e.to_string()))?;

    let mut files = Vec::new();
    collect_files_bounded(&canon_root, &canon_root, &mut files);

    let mut content = String::new();
    let mut included = 0usize;
    let mut skipped = 0usize;
    let mut truncated = false;

    for file in files {
        let len = fs::metadata(&file).map(|m| m.len()).unwrap_or(u64::MAX);
        if len > MAX_FS_READ_BYTES as u64 {
            skipped += 1;
            continue;
        }
        let body = match fs::read_to_string(&file) {
            Ok(s) => s,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let rel = file
            .strip_prefix(&canon_root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        let block = format!("=== FILE: {rel} ===\n{body}\n\n");
        if content.len() + block.len() > char_cap {
            truncated = true;
            break;
        }
        content.push_str(&block);
        included += 1;
    }

    let estimated_tokens = content.len().div_ceil(4);
    Ok(RepoPackResult {
        files_included: included,
        files_skipped_secret_or_size: skipped,
        estimated_tokens,
        truncated,
        content,
    })
}

/// Strict read-only SQL validator allowing only a single `SELECT`, `WITH`, or `EXPLAIN` query (`CWE-89`).
pub fn validate_sql_readonly(query: &str) -> Result<(), NativeMcpCoreError> {
    if query.len() > 16_384 || query.chars().any(|c| c == '\0') {
        return Err(NativeMcpCoreError::SqlWriteOrUnsafeDenied(
            "oversized or NUL query",
        ));
    }
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(NativeMcpCoreError::SqlWriteOrUnsafeDenied("empty query"));
    }
    if trimmed.contains("--") || trimmed.contains("/*") || trimmed.contains("*/") {
        // SECURITY: reject SQL comments that can hide stacked payloads (`CWE-89`).
        return Err(NativeMcpCoreError::SqlWriteOrUnsafeDenied(
            "comments disallowed",
        ));
    }
    let without_trailing = trimmed.strip_suffix(';').unwrap_or(trimmed);
    if without_trailing.contains(';') {
        return Err(NativeMcpCoreError::SqlWriteOrUnsafeDenied(
            "multiple statements disallowed",
        ));
    }
    let upper = without_trailing.to_ascii_uppercase();
    let first = upper.split_whitespace().next().unwrap_or("");
    if !matches!(first, "SELECT" | "WITH" | "EXPLAIN") {
        return Err(NativeMcpCoreError::SqlWriteOrUnsafeDenied(
            "must start with SELECT/WITH/EXPLAIN",
        ));
    }
    const FORBIDDEN: &[&str] = &[
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "VACUUM",
        "REINDEX",
        "REPLACE",
        "TRUNCATE",
        "COPY",
        "LOAD_EXTENSION",
        "GRANT",
        "REVOKE",
    ];
    let tokens: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    for bad in FORBIDDEN {
        if tokens.contains(bad) {
            return Err(NativeMcpCoreError::SqlWriteOrUnsafeDenied(
                "mutating or admin keyword",
            ));
        }
    }
    Ok(())
}

/// Validates an outbound HTTP(S) fetch URL against SSRF targets (`CWE-918`).
pub fn validate_fetch_url_ssrf(raw_url: &str) -> Result<(), NativeMcpCoreError> {
    if raw_url.is_empty() || raw_url.len() > 2_048 || raw_url.chars().any(|c| c.is_control()) {
        return Err(NativeMcpCoreError::SsrfBlocked(
            "invalid URL length or control chars",
        ));
    }
    let rest = if let Some(r) = raw_url.strip_prefix("https://") {
        r
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        r
    } else {
        return Err(NativeMcpCoreError::SsrfBlocked(
            "only http:// and https:// allowed",
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        // SECURITY: reject userinfo smuggling (`user@host`) and empty authority (`CWE-918`).
        return Err(NativeMcpCoreError::SsrfBlocked(
            "userinfo or empty host disallowed",
        ));
    }
    let host_raw = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket
            .split(']')
            .next()
            .ok_or(NativeMcpCoreError::SsrfBlocked("malformed IPv6 host"))?
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || host == "metadata.google.internal"
    {
        return Err(NativeMcpCoreError::SsrfBlocked(
            "local or internal hostname blocked",
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.to_ipv4_mapped().is_some_and(|m| {
                        m.is_loopback() || m.is_private() || m.is_link_local() || m.is_unspecified()
                    })
            }
        };
        if blocked {
            return Err(NativeMcpCoreError::SsrfBlocked(
                "non-public IP address blocked",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_workspace() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nexus_nmcp04_{nanos}"));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::write(
            dir.join("src/main.rs"),
            "fn main() { println!(\"hello nexus\"); }\n",
        )
        .unwrap();
        fs::write(dir.join(".env"), "API_KEY=do_not_expose\n").unwrap();
        fs::write(dir.join("node_modules/pkg/index.js"), "hello nexus ignored").unwrap();
        dir
    }

    #[test]
    fn fs_read_search_and_pack_block_traversal_secrets_and_ignored_dirs() {
        let dir = temp_workspace();
        let txt = fs_read_allowlisted(&dir, "src/main.rs", 1024).unwrap();
        assert!(txt.contains("hello nexus"));
        assert!(matches!(
            fs_read_allowlisted(&dir, "../etc/passwd", 1024),
            Err(NativeMcpCoreError::PathTraversalDenied(_))
        ));
        assert!(matches!(
            fs_read_allowlisted(&dir, ".env", 1024),
            Err(NativeMcpCoreError::PathTraversalDenied(_))
        ));

        let hits = fs_search_bounded(&dir, "hello nexus", 10, 4096).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rel_path, "src/main.rs");

        let pack = pack_repo_bounded(&dir, 4096).unwrap();
        assert_eq!(pack.files_included, 1);
        assert!(!pack.content.contains("do_not_expose"));
        assert!(!pack.content.contains("node_modules"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_to_markdown_strips_scripts_styles_and_preserves_structure() {
        let html = "<!-- secret --><h1>Title</h1><script>alert(1)</script><style>body{}</style><p>Hello &amp; <b>world</b></p><li>Item</li>";
        let md = html_to_markdown(html, 1024).unwrap();
        assert!(md.contains("# Title"));
        assert!(md.contains("Hello & world"));
        assert!(md.contains("- Item"));
        assert!(!md.contains("alert(1)"));
        assert!(!md.contains("body{}"));
        assert!(!md.contains("secret"));
    }

    #[test]
    fn sql_and_ssrf_guards_fail_closed() {
        assert!(validate_sql_readonly("SELECT id, name FROM docs WHERE id = 1;").is_ok());
        assert!(validate_sql_readonly("WITH cte AS (SELECT 1) SELECT * FROM cte").is_ok());
        assert!(validate_sql_readonly("DROP TABLE docs").is_err());
        assert!(validate_sql_readonly("SELECT 1; DELETE FROM docs").is_err());
        assert!(validate_sql_readonly("SELECT 1 -- comment").is_err());
        assert!(validate_sql_readonly("PRAGMA table_info(docs)").is_err());

        assert!(validate_fetch_url_ssrf("https://example.com/docs").is_ok());
        assert!(validate_fetch_url_ssrf("file:///etc/passwd").is_err());
        assert!(validate_fetch_url_ssrf("http://127.0.0.1:8080/admin").is_err());
        assert!(validate_fetch_url_ssrf("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_fetch_url_ssrf("http://10.0.0.1/internal").is_err());
        assert!(validate_fetch_url_ssrf("https://user:pass@example.com").is_err());
        assert!(validate_fetch_url_ssrf("http://localhost/health").is_err());
        assert!(validate_fetch_url_ssrf("http://[::ffff:127.0.0.1]/").is_err());
    }
}
