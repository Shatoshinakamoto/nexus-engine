//! File: claude-rust/core/src/redact.rs
//!
//! Purpose: removes secrets and personal details from text before it is written to a service log, shown as an
//! error, or put into a diagnostics bundle. Port of claude-ui `src/shared/redact.ts` (same rules, same order).
//! Inputs: arbitrary log or error text (untrusted). Outputs: the text with sensitive spans replaced by markers.
//! Security: CWE-532 (sensitive data in logs), CWE-200 (exposure), NIST AU-9. The regex crate matches in linear
//! time, so no input can make a rule slow (CWE-1333). The JavaScript patterns' `\b`, `\s`, `\d` and `/i` are
//! written out explicitly (ASCII word boundary, JavaScript white space, `[0-9]`, `[Aa]`-style letter classes) so
//! each rule matches exactly what it matches in Node.js. Redaction is best effort; diagnostics also leave out
//! prompts and chat content entirely.
//! Dependencies: regex.

use regex::Regex;
use std::sync::LazyLock;

use crate::js::JS_WS_CLASS;

/// A case-insensitive ASCII word as explicit classes (`[Aa][Pp][Ii]`), the way JavaScript's `/i` without the
/// `u` flag matches it (no Unicode case folding such as the Kelvin sign matching `k`).
fn ci(word: &str) -> String {
    word.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                format!("[{}{}]", c.to_ascii_uppercase(), c.to_ascii_lowercase())
            } else {
                regex::escape(&c.to_string())
            }
        })
        .collect()
}

static RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let ws = JS_WS_CLASS;
    let b = r"(?-u:\b)";
    let rules = [
        // Bearer / basic auth headers.
        (
            format!(
                r"{b}({}[{ws}]*[:=][{ws}]*)(?:{}|{})[{ws}]+[A-Za-z0-9._~+/=-]{{8,}}",
                ci("authorization"),
                ci("bearer"),
                ci("basic")
            ),
            "${1}[REDACTED]",
        ),
        // Well-known token prefixes (OpenAI/Anthropic, Hugging Face, GitHub, Slack, AWS access key ids).
        (
            format!(
                r"{b}(?:sk-(?:ant-)?[A-Za-z0-9_-]{{16,}}|hf_[A-Za-z0-9]{{16,}}|gh[pousr]_[A-Za-z0-9]{{20,}}|xox[abpr]-[A-Za-z0-9-]{{10,}}|AKIA[0-9A-Z]{{16}}){b}"
            ),
            "[REDACTED_TOKEN]",
        ),
        // key=value pairs whose name says secret.
        (
            format!(
                r#"{b}((?:{}[_-]?{}|{}|{}|{}|{})[{ws}]*[:=][{ws}]*)["']?[^{ws}"',;]{{4,}}"#,
                ci("api"),
                ci("key"),
                ci("token"),
                ci("secret"),
                ci("password"),
                ci("passwd")
            ),
            "${1}[REDACTED]",
        ),
        // Email addresses.
        (
            format!(r"{b}[A-Za-z0-9._%+-]{{1,64}}@[A-Za-z0-9.-]{{1,253}}\.[A-Za-z]{{2,24}}{b}"),
            "[REDACTED_EMAIL]",
        ),
        // User names in home folder paths (Linux, macOS, Windows).
        (
            format!(r"(/home/|/Users/|[A-Za-z]:\\Users\\)[^/\\{ws}]+"),
            "${1}[USER]",
        ),
        // Private IPv4 ranges (10/8, 172.16/12, 192.168/16).
        (
            format!(
                r"{b}(?:10\.[0-9]{{1,3}}|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{{1,3}}\.[0-9]{{1,3}}{b}"
            ),
            "[PRIVATE_IP]",
        ),
    ];
    rules
        .into_iter()
        .map(|(p, r)| (Regex::new(&p).expect("static redaction pattern"), r))
        .collect()
});

/// Returns `text` with every rule applied, in order.
pub fn redact(text: &str) -> String {
    let mut out = text.to_string();
    for (pattern, replacement) in RULES.iter() {
        out = pattern.replace_all(&out, *replacement).into_owned();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn masks_known_secrets() {
        assert_eq!(
            redact("Authorization: Bearer abcdefgh1234"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(
            redact("key sk-ant-0123456789abcdefXYZ end"),
            "key [REDACTED_TOKEN] end"
        );
        assert_eq!(redact("PASSWORD=hunter22"), "PASSWORD=[REDACTED]");
        assert_eq!(
            redact("mail a.b@example.org now"),
            "mail [REDACTED_EMAIL] now"
        );
        assert_eq!(
            redact("/home/alice/x and C:\\Users\\bob\\y"),
            "/home/[USER]/x and C:\\Users\\[USER]\\y"
        );
        assert_eq!(redact("at 192.168.1.20:80"), "at [PRIVATE_IP]:80");
        // JavaScript's /i does not fold the Kelvin sign onto k.
        assert_eq!(redact("api_\u{212a}ey=abcdef"), "api_\u{212a}ey=abcdef");
    }
}
