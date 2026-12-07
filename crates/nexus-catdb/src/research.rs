//! File: crates/nexus-catdb/src/research.rs
//!
//! Purpose: link normalisation for the catdb research cache. Two spellings of the same page
//! (`HTTPS://Example.org:443/a?utm_source=x#top` and `https://example.org/a`) must map to one cache
//! key, so a link that was already read and learned is not fetched again.
//!
//! Inputs: untrusted URL strings from agents, tools or the desktop app.
//! Outputs: a normalised `http`/`https` URL and its SHA-256 cache key.
//!
//! Security controls:
//! - CWE-918: nothing here (or anywhere in this crate) fetches a URL; only the text is normalised.
//! - CWE-522 / CWE-200: URLs carrying credentials (`user:pass@host`) are refused, so secrets are
//!   never stored in the cache or shown in the desktop app.
//! - CWE-20: scheme allow-list (`http`, `https`), length cap, no control characters or spaces,
//!   host characters allow-listed.
//!
//! Dependencies: sha2 + hex (workspace pins) for the key (FIPS 180-4 SHA-256).

use sha2::{Digest, Sha256};

use crate::CatDbError;

/// Longest accepted URL.
pub const MAX_URL_LEN: usize = 2048;

/// Query parameters that only track clicks and never change the page.
fn is_tracking_param(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("utm_")
        || matches!(
            n.as_str(),
            "fbclid" | "gclid" | "mc_cid" | "mc_eid" | "msclkid"
        )
}

/// Normalises a link for the research cache.
///
/// * `raw`: the link as given (untrusted).
/// * Returns the normalised URL: lowercase scheme and host, default port removed, fragment removed,
///   tracking parameters removed, empty path written as `/`.
/// * Errors: `bad_url` for anything that is not a plain `http`/`https` URL; `url_credentials` when
///   the URL carries a user name or password.
///
/// Security: see the file header (CWE-20, CWE-522).
pub fn normalize_url(raw: &str) -> Result<String, CatDbError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > MAX_URL_LEN
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CatDbError("bad_url"));
    }
    let (scheme, rest) = s.split_once("://").ok_or(CatDbError("bad_url"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CatDbError("bad_url"));
    }
    // Drop the fragment first: it never reaches the server.
    let rest = rest.split('#').next().unwrap_or("");
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    if authority.contains('@') {
        // SECURITY: credentials in links are refused, never stored (CWE-522).
        return Err(CatDbError("url_credentials"));
    }
    let mut host = authority.to_ascii_lowercase();
    let default_port = if scheme == "http" { ":80" } else { ":443" };
    if host.ends_with(default_port) && !host.ends_with(']') {
        host.truncate(host.len() - default_port.len());
    }
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '_'))
    {
        return Err(CatDbError("bad_url"));
    }
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };
    let path = if path.is_empty() { "/" } else { path };
    let mut out = format!("{scheme}://{host}{path}");
    if let Some(q) = query {
        let kept: Vec<&str> = q
            .split('&')
            .filter(|kv| !kv.is_empty())
            .filter(|kv| !is_tracking_param(kv.split('=').next().unwrap_or("")))
            .collect();
        if !kept.is_empty() {
            out.push('?');
            out.push_str(&kept.join("&"));
        }
    }
    Ok(out)
}

/// SHA-256 (hex) of a normalised URL: the research cache's primary key.
pub fn url_key(normalized: &str) -> String {
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_of_one_page_share_a_key() {
        let a = normalize_url("HTTPS://Example.ORG:443/a/b?utm_source=x&id=7#top").unwrap();
        let b = normalize_url("https://example.org/a/b?id=7").unwrap();
        assert_eq!(a, "https://example.org/a/b?id=7");
        assert_eq!(url_key(&a), url_key(&b));
        assert_eq!(
            normalize_url("http://example.org").unwrap(),
            "http://example.org/"
        );
    }

    #[test]
    fn hostile_urls_are_refused() {
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://x.org/",
            "https://exa mple.org/",
            "https://example.org/\nx",
            "https:///nohost",
            "https://ex<am>ple.org/",
        ] {
            assert_eq!(normalize_url(bad), Err(CatDbError("bad_url")), "{bad}");
        }
        assert_eq!(
            normalize_url("https://user:pw@example.org/"),
            Err(CatDbError("url_credentials"))
        );
        assert!(normalize_url(&format!("https://e.org/{}", "a".repeat(MAX_URL_LEN))).is_err());
    }
}
