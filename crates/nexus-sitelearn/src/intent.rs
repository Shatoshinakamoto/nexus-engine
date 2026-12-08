//! File: crates/nexus-sitelearn/src/intent.rs
//!
//! Purpose: SL-2 "learn this site" chat intent. Finds the web links a person typed in a chat
//! message and whether the message asks to learn them ("learn this site https://...", "index
//! https://...", "read the docs at https://..."). The result is a list of *suggestions*: the
//! desktop shows a "Learn this site" button next to each, and only the person's click sends the
//! `learn` op. Nothing here fetches anything.
//!
//! Inputs and trust boundaries: the text is the person's own message (untrusted bytes, capped at
//! 64 KiB). Model output, tool results and fetched page text must NEVER be passed here: a page
//! that says "learn https://evil" would otherwise start crawls (OWASP LLM01 prompt injection,
//! CWE-74). The runtime route that calls this documents the same rule.
//!
//! Security controls:
//! - No regex backtracking: links are found with a byte scan (no ReDoS, CWE-1333).
//! - Caps: 64 KiB of text, 8 links, 2,048 bytes per link (CWE-400).
//! - Every link goes through the same URL checks as a learn request ([`crate::scope::check_url`]);
//!   a link the checks refuse is reported with its fixed error code and no button.
//! - No network access; DNS checks happen only when the person actually asks to learn.
//!
//! Dependencies: crate::scope (URL policy), crate::config.

use serde::Serialize;

use crate::config::SiteLearnConfig;
use crate::scope::{check_url, default_category, SiteScope};

/// Largest message scanned.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Most links reported per message.
pub const MAX_LINKS: usize = 8;
/// Longest link considered.
pub const MAX_LINK_BYTES: usize = 2048;

/// Verbs that make a message an explicit request to learn the link(s) in it.
const LEARN_WORDS: &[&str] = &[
    "learn this site",
    "learn the site",
    "learn this repo",
    "learn this page",
    "learn site",
    "learn from",
    "learn ",
    "index this",
    "index ",
    "read the docs",
    "read this site",
    "study this",
    "remember this site",
    "context this",
    "add this site",
];

/// One link found in the message.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SiteSuggestion {
    /// The link as typed (trimmed of trailing punctuation).
    pub url: String,
    /// Scope key the crawl would use (`scheme://host:port/prefix`), when the link is allowed.
    pub scope: Option<String>,
    /// Default category the pages would go to.
    pub category: Option<String>,
    /// Fixed refusal code (`https_only`, `private_address`, `denied_host`, ...) when not allowed.
    pub refused: Option<String>,
}

/// What the message asks for.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct Intent {
    /// True when the message uses one of the learn verbs (the desktop then shows the button
    /// prominently; otherwise it offers it quietly next to the link).
    pub asks_to_learn: bool,
    pub links: Vec<SiteSuggestion>,
}

/// Finds learnable links in a person's own message. See the file header for the trust rule.
pub fn detect(text: &str, cfg: &SiteLearnConfig) -> Intent {
    let text = if text.len() > MAX_TEXT_BYTES {
        // Cut on a char boundary at or below the cap.
        let mut end = MAX_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    let lower = text.to_ascii_lowercase();
    let asks_to_learn = LEARN_WORDS.iter().any(|w| lower.contains(w));
    let mut links = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in find_links(text) {
        if links.len() >= MAX_LINKS {
            break;
        }
        if !seen.insert(raw.to_string()) {
            continue;
        }
        let checked = check_url(raw, cfg).and_then(|u| {
            // SECURITY: a literal non-public IP is refused here too, so no button is offered for
            // it (names are resolved and checked only when the person asks, CWE-918).
            if let Some(url::Host::Ipv4(ip)) = u.host() {
                if !crate::net::is_public_ip(std::net::IpAddr::V4(ip))
                    && !cfg
                        .insecure_allow_private_hosts
                        .iter()
                        .any(|h| h == &ip.to_string())
                {
                    return Err(crate::SiteLearnError("private_address"));
                }
            }
            if let Some(url::Host::Ipv6(ip)) = u.host() {
                if !crate::net::is_public_ip(std::net::IpAddr::V6(ip)) {
                    return Err(crate::SiteLearnError("private_address"));
                }
            }
            SiteScope::from_seed(&u, false)
        });
        let s = match checked {
            Ok(scope) => SiteSuggestion {
                url: raw.to_string(),
                category: Some(default_category(&scope)),
                scope: Some(scope.key()),
                refused: None,
            },
            Err(e) => SiteSuggestion {
                url: raw.to_string(),
                scope: None,
                category: None,
                refused: Some(e.0.to_string()),
            },
        };
        links.push(s);
    }
    Intent {
        asks_to_learn,
        links,
    }
}

/// Byte scan for `http://` / `https://` links; stops at whitespace, quotes and angle brackets and
/// drops trailing sentence punctuation. Linear time.
fn find_links(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = if lb[i..].starts_with(b"https://") || lb[i..].starts_with(b"http://") {
            i
        } else {
            i += 1;
            continue;
        };
        let mut end = start;
        while end < bytes.len()
            && end - start < MAX_LINK_BYTES
            && !bytes[end].is_ascii_whitespace()
            && !matches!(bytes[end], b'"' | b'\'' | b'<' | b'>' | b'`' | b'|')
        {
            end += 1;
        }
        // Trailing punctuation and a closing bracket that is not part of the link.
        while end > start
            && matches!(
                bytes[end - 1],
                b'.' | b',' | b';' | b':' | b'!' | b'?' | b')' | b']' | b'}'
            )
        {
            end -= 1;
        }
        if end - start < MAX_LINK_BYTES
            && text.is_char_boundary(start)
            && text.is_char_boundary(end)
        {
            out.push(&text[start..end]);
        }
        i = end.max(start + 1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_links_and_the_learn_verb() {
        let cfg = SiteLearnConfig::default();
        let i = detect(
            "Please learn this site: https://docs.example.org/guide/intro.html. Thanks!",
            &cfg,
        );
        assert!(i.asks_to_learn);
        assert_eq!(i.links.len(), 1);
        assert_eq!(i.links[0].url, "https://docs.example.org/guide/intro.html");
        assert_eq!(
            i.links[0].scope.as_deref(),
            Some("https://docs.example.org:443/guide")
        );
        assert!(i.links[0].refused.is_none());

        let i = detect("what does (https://example.com/a) say?", &cfg);
        assert!(!i.asks_to_learn);
        assert_eq!(i.links[0].url, "https://example.com/a");
    }

    #[test]
    fn refuses_unsafe_links_without_fetching() {
        let cfg = SiteLearnConfig::default();
        let i = detect(
            "learn http://example.com/ and https://localhost/x and https://10.0.0.1/",
            &cfg,
        );
        let codes: Vec<_> = i.links.iter().map(|l| l.refused.clone()).collect();
        assert!(codes[0].is_some(), "http refused while https_only");
        assert!(codes[1].is_some(), "internal name refused");
        assert!(codes[2].is_some(), "private address refused");
    }

    #[test]
    fn caps_links_and_ignores_duplicates() {
        let cfg = SiteLearnConfig::default();
        let text = (0..20)
            .map(|n| format!("https://e{n}.example.com/ https://e{n}.example.com/"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(detect(&text, &cfg).links.len(), MAX_LINKS);
        let huge = format!("https://example.com/{}", "a".repeat(5000));
        assert!(detect(&huge, &cfg).links.is_empty());
        assert!(detect("ÿ https://exa", &cfg).links.len() <= 1);
    }
}
