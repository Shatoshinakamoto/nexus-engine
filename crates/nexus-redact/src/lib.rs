//! File: crates/nexus-redact/src/lib.rs
//!
//! Purpose: one copy of the NEXUS redaction rules, shared by
//! - claude-rust `redact.rs` (service logs, errors, diagnostics; a port of claude-ui `src/shared/redact.ts`, same
//!   rules, same order: [`redact`]),
//! - `nexus pack` (NTI-5: [`redact_counted`] = private-key blocks, secret-named code values, environment-style lines,
//!   then [`redact`]; measured 0 of 11 planted secrets leaking),
//! - the nexus-catdb transcript importer (NTI-84 / NTI-46), so imported agent transcripts are redacted exactly like a
//!   pack.
//!
//! Moved here unchanged from claude-rust core (`redact.rs` and `pack.rs`) on 2026-12-12; the claude-rust modules
//! re-export these functions, and their tests still run against them.
//!
//! Inputs: arbitrary untrusted text. Outputs: the text with sensitive spans replaced by markers (`[REDACTED]`,
//! `[REDACTED_TOKEN]`, `[REDACTED_EMAIL]`, `[USER]`, `[PRIVATE_IP]`, `[REDACTED_PRIVATE_KEY]`).
//!
//! Security: CWE-532 (sensitive data in logs), CWE-200 (exposure), CWE-798 (hard-coded credentials), NIST AU-9.
//! The regex crate matches in linear time, so no input can make a rule slow (CWE-1333). The JavaScript patterns'
//! `\b`, `\s`, `\d` and `/i` are written out explicitly (ASCII word boundary, JavaScript white space, `[0-9]`,
//! `[Aa]`-style letter classes) so each rule matches exactly what it matches in Node.js. Redaction is best effort.
//!
//! Dependencies: regex.

use regex::Regex;
use std::sync::LazyLock;

/// JavaScript's `\s` white-space set as a character-class body (same value as claude-rust `js::JS_WS_CLASS`; a
/// claude-rust test checks they stay equal).
pub const JS_WS_CLASS: &str = r"\t\n\x0B\x0C\r \x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}";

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

static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")
        .expect("static pattern")
});

/// Secret-named identifiers in code (`DB_PASSWORD = "..."`, `"apiKey": '...'`, `client_secret: "..."`). The
/// shared `redact` key=value rule needs a word boundary before the name, so a prefixed name such as `DB_PASSWORD`
/// slips past it; this rule takes any identifier that CONTAINS a secret word. Only quoted values with no white
/// space, 6 or more characters, are replaced, so UI text such as `passwordLabel = "Enter password"` and code such
/// as `token = next_token()` stay readable. The regex crate matches in linear time (CWE-1333).
static CODE_SECRET: LazyLock<[Regex; 2]> = LazyLock::new(|| {
    let name = r#"(?i)(\b[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|credentials?)[A-Za-z0-9_.-]*["']?[ \t]*[:=][ \t]*)"#;
    [
        Regex::new(&format!(r#"{name}"[^"\s$<{{%][^"\s]{{5,}}""#)).expect("static pattern"),
        Regex::new(&format!(r#"{name}'[^'\s$<{{%][^'\s]{{5,}}'"#)).expect("static pattern"),
    ]
});

/// Environment-style lines (`export STRIPE_SECRET_KEY=...`, `DB_PASSWORD=...` in shell, compose and CI files):
/// an upper-case name containing a secret word and an unquoted value. Values that are references (`$VAR`,
/// `${{ secrets.X }}`, `<placeholder>`, `%VAR%`) are left alone.
static ENV_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^([ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)[A-Z0-9_]*[ \t]*=[ \t]*)[^\s"'$<{%#][^\s]{5,}"#)
        .expect("static pattern")
});

/// Applies [`CODE_SECRET`] and [`ENV_SECRET`] line by line, and only to lines that hold a secret word and a `=` or
/// `:` (a cheap ASCII pre-check). Same result as running the rules over the whole text, because no rule crosses a
/// line; about 4x faster on a real source tree, since most lines are skipped without running a regex.
fn redact_secret_lines(text: &str) -> String {
    const WORDS: [&str; 8] = [
        "password",
        "passwd",
        "secret",
        "token",
        "key",
        "private",
        "access",
        "credential",
    ];
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let worth = (line.contains('=') || line.contains(':')) && {
            let lower = line.to_ascii_lowercase();
            WORDS.iter().any(|w| lower.contains(w))
        };
        if !worth {
            out.push_str(line);
            continue;
        }
        let l = CODE_SECRET[0].replace_all(line, "${1}\"[REDACTED]\"");
        let l = CODE_SECRET[1].replace_all(&l, "${1}'[REDACTED]'");
        let l = ENV_SECRET.replace_all(&l, "${1}[REDACTED]");
        out.push_str(&l);
    }
    out
}

/// Redacts secrets and personal details (the `nexus pack` redactor); returns the text and how many spans were
/// replaced.
///
/// Order: private-key blocks, secret-named code values, environment-style lines, then the shared `redact` rules
/// (tokens with known prefixes, `key=value`, e-mail addresses, home-folder user names, private IPv4).
pub fn redact_counted(text: &str) -> (String, usize) {
    let markers = |s: &str| {
        s.matches("[REDACTED").count()
            + s.matches("[USER]").count()
            + s.matches("[PRIVATE_IP]").count()
    };
    let before = markers(text);
    let step = PRIVATE_KEY
        .replace_all(text, "[REDACTED_PRIVATE_KEY]")
        .into_owned();
    // SECURITY: secret-named values in code and env-style lines (CWE-798 hard-coded credentials, CWE-200).
    let step = redact_secret_lines(&step);
    let out = redact(&step);
    let n = markers(&out).saturating_sub(before);
    (out, n)
}

#[cfg(test)]
mod tests {
    use super::{redact, redact_counted};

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

    #[test]
    fn pack_rules_count_what_they_replace() {
        let key = concat!(
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\nabc\n-----END RSA ",
            "PRIVATE KEY-----"
        );
        let (out, n) = redact_counted(&format!(
            "{key}\nDB_PASSWORD = \"hunter22x\"\nexport STRIPE_SECRET_KEY=abcdef123\n"
        ));
        assert_eq!(n, 3, "{out}");
        assert!(
            !out.contains("hunter22x") && !out.contains("abcdef123") && !out.contains("\nabc\n")
        );
    }
}
