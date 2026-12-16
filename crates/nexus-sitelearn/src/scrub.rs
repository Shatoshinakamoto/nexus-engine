//! File: crates/nexus-sitelearn/src/scrub.rs
//!
//! Purpose: removes credential-looking strings from page text before it is stored or learned.
//! Public pages sometimes carry leaked keys (a pasted config, a README with a token); NEXUS must
//! never copy those into a model's database, chat context or a shared dataset.
//!
//! Inputs: extracted page text (untrusted).
//! Outputs: the text with each secret replaced by `[redacted:<kind>]`, and the number replaced.
//!
//! Security controls:
//! - CWE-312 / CWE-522 / CWE-200: known token shapes (cloud keys, Git host tokens, chat-app
//!   tokens, AI provider keys, JWTs, PEM private keys) and `password=...`-style assignments are
//!   replaced; only the kind is kept, never a prefix or hash of the value.
//! - CWE-1333: Rust `regex` runs in linear time (no ReDoS); patterns are compiled once.
//!
//! This is defence in depth, not a guarantee: unknown token formats can slip through. The
//! limitation is documented in docs/features/site-learning.md.
//!
//! Dependencies: regex.

use std::sync::OnceLock;

use regex::Regex;

/// (kind, pattern). Order matters: specific shapes before the generic assignment rule.
const PATTERNS: &[(&str, &str)] = &[
    (
        "private_key",
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    ),
    ("aws_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "github_token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})\b",
    ),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    ("slack_token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    ("ai_key", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}\b"),
    ("google_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    (
        "stripe_key",
        r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b",
    ),
    ("hf_token", r"\bhf_[A-Za-z0-9]{30,}\b"),
    (
        "jwt",
        r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b",
    ),
    (
        "url_credentials",
        r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://[^\s/:@]{1,128}:[^\s/@]{1,256}@",
    ),
];

/// `password = value`, `api_key: "value"`, `secret=value` ... (the value is replaced).
const ASSIGNMENT: &str = r#"(?i)\b((?:pass(?:word|wd)?|secret|api[_\-]?key|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|private[_\-]?key)["']?\s*[:=]\s*)["']?[^\s"'<>,;]{6,}["']?"#;

fn compiled() -> &'static (Vec<(&'static str, Regex)>, Regex) {
    static RE: OnceLock<(Vec<(&'static str, Regex)>, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        let list = PATTERNS
            .iter()
            .map(|(k, p)| (*k, Regex::new(p).expect("static scrub pattern compiles")))
            .collect();
        (
            list,
            Regex::new(ASSIGNMENT).expect("static assignment pattern compiles"),
        )
    })
}

/// Replaces secrets in `text`; returns the cleaned text and how many were replaced.
pub fn scrub(text: &str) -> (String, usize) {
    let (list, assign) = compiled();
    let mut out = text.to_string();
    let mut n = 0usize;
    for (kind, re) in list {
        let hits = re.find_iter(&out).count();
        if hits > 0 {
            n += hits;
            // SECURITY: only the kind survives, never any part of the value (CWE-312).
            out = re
                .replace_all(&out, format!("[redacted:{kind}]").as_str())
                .into_owned();
        }
    }
    let hits = assign
        .find_iter(&out)
        .filter(|m| !m.as_str().contains("[redacted:"))
        .count();
    if hits > 0 {
        n += hits;
        out = assign
            .replace_all(&out, |c: &regex::Captures| {
                if c[0].contains("[redacted:") {
                    c[0].to_string()
                } else {
                    format!("{}[redacted:assignment]", &c[1])
                }
            })
            .into_owned();
    }
    (out, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_shapes_are_removed() {
        let page = concat!(
            "Set AKIA",
            "ABCDEFGHIJKLMNOP and ghp_",
            "abcdefghijklmnopqrstuvwxyz0123456789 then ",
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz and password = hunter2hunter2 ",
            "and https://bob:s3cret@example.org/x and xoxb-1234567890-abcdef.\n",
            "-----BEGIN ",
            "RSA PRIVATE KEY-----\nMIIEow\n-----END ",
            "RSA PRIVATE KEY-----"
        );
        let (clean, n) = scrub(page);
        for secret in [
            "AKIAABCD",
            "ghp_abc",
            "sk-ant-api03",
            "hunter2",
            "s3cret",
            "xoxb-",
            "MIIEow",
        ] {
            assert!(!clean.contains(secret), "{secret} left in: {clean}");
        }
        assert!(n >= 7, "{n}");
        assert!(clean.contains("[redacted:aws_key]"));
        assert!(clean.contains("password = [redacted:assignment]"));
    }

    #[test]
    fn ordinary_prose_is_kept() {
        let s = "The password policy needs 12 characters. Use an API key from settings.";
        assert_eq!(scrub(s), (s.to_string(), 0));
    }
}
