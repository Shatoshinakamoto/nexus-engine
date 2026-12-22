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

/// Masks keys, tokens and passwords only, and leaves addresses, user names, mail addresses and folders readable.
///
/// For a question that a person answers: what they decide about must stay readable, and only a key must not stand on
/// the screen. Logs and reports use [`redact`].
pub fn redact_keys(text: &str) -> String {
    let out = PRIVATE_KEY.replace_all(text, "[REDACTED_PRIVATE_KEY]");
    let out = MORE_TOKENS.replace_all(&out, "[REDACTED_TOKEN]");
    let mut out = ENV_IN_TEXT
        .replace_all(&redact_secret_lines(&out), "${1}[REDACTED]")
        .into_owned();
    // The first three rules: authorization headers, token shapes, name=value pairs whose name says secret.
    for (pattern, replacement) in &RULES[..3] {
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

/// The same names as [`ENV_SECRET`] anywhere in a line, for lists such as `variables: MODE=a, DB_PASSWORD=...`.
/// Only [`redact_keys`] uses it.
static ENV_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)[A-Z0-9_]*=["']?)[^\s"',;$<{%#\[][^\s"',;]{3,}"#)
        .expect("static pattern")
});

/// Token shapes that [`redact`] does not know (it stays rule-for-rule equal to claude-ui `redact.ts`): GitLab
/// (`glpat-`), Google API keys (`AIza`), GitHub fine-grained tokens, npm, Stripe, temporary AWS key ids and JSON Web
/// Tokens (three base64url parts, the first two starting `eyJ`, RFC 7519). Gap found by the IDE publish work
/// (CSH-23, 2026-12-22): these were packed and signed as "0 redacted".
static MORE_TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?-u:\b)(?:gl(?:pat|dt|rt|ptt|cbt|soat)-[A-Za-z0-9_.-]{20,}|AIza[A-Za-z0-9_-]{35}|github_pat_[A-Za-z0-9_]{22,}|npm_[A-Za-z0-9]{36}|[srp]k_live_[A-Za-z0-9]{16,}|ASIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})",
    )
    .expect("static pattern")
});

/// One thing [`scan`] found: where and by which rule, never the text itself (CWE-532).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Line in the original text, from 1.
    pub line: usize,
    /// `private_key`, `token`, `secret_value`, `auth_header`, `email`, `home_path` or `private_ip`.
    pub rule: &'static str,
}

/// Most findings [`scan`] returns for one text (CWE-770).
pub const MAX_FINDINGS: usize = 1000;

/// Lists what [`redact_counted`] would replace in `text`, sorted by line; for a review before publishing.
///
/// Runs the same rules in the same order on a working copy. Line breaks inside a replaced span are kept in that copy,
/// so the numbers stay those of the original. A span that a later rule matches again is reported once.
pub fn scan(text: &str) -> Vec<Finding> {
    // Same order as RULES.
    const NAMES: [&str; 6] = [
        "auth_header",
        "token",
        "secret_value",
        "email",
        "home_path",
        "private_ip",
    ];
    let mut steps: Vec<(&Regex, &str, &'static str)> = vec![
        (&PRIVATE_KEY, "[REDACTED_PRIVATE_KEY]", "private_key"),
        (&MORE_TOKENS, "[REDACTED_TOKEN]", "token"),
        (&CODE_SECRET[0], "${1}\"[REDACTED]\"", "secret_value"),
        (&CODE_SECRET[1], "${1}'[REDACTED]'", "secret_value"),
        (&ENV_SECRET, "${1}[REDACTED]", "secret_value"),
    ];
    steps.extend(RULES.iter().zip(NAMES).map(|((re, rep), n)| (re, *rep, n)));
    let breaks = |s: &str| s.bytes().filter(|b| *b == b'\n').count();
    let mut found = Vec::new();
    let mut cur = text.to_string();
    for (re, rep, rule) in steps {
        let mut next = String::with_capacity(cur.len());
        let (mut at, mut line) = (0usize, 1usize);
        for c in re.captures_iter(&cur) {
            let m = c.get(0).expect("group 0 always matches");
            next.push_str(&cur[at..m.start()]);
            line += breaks(&cur[at..m.start()]);
            if !m.as_str().contains("[REDACTED") {
                found.push(Finding { line, rule });
            }
            let from = next.len();
            c.expand(rep, &mut next);
            let lost = breaks(m.as_str()).saturating_sub(breaks(&next[from..]));
            next.extend(std::iter::repeat_n('\n', lost));
            line += breaks(m.as_str());
            at = m.end();
        }
        next.push_str(&cur[at..]);
        cur = next;
    }
    found.sort_by_key(|f| f.line);
    found.truncate(MAX_FINDINGS);
    found
}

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
/// Order: private-key blocks, further token shapes ([`MORE_TOKENS`]), secret-named code values, environment-style lines, then the shared `redact` rules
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
    let step = MORE_TOKENS
        .replace_all(&step, "[REDACTED_TOKEN]")
        .into_owned();
    // SECURITY: secret-named values in code and env-style lines (CWE-798 hard-coded credentials, CWE-200).
    let step = redact_secret_lines(&step);
    let out = redact(&step);
    let n = markers(&out).saturating_sub(before);
    (out, n)
}

#[cfg(test)]
mod tests {
    use super::{redact, redact_counted, redact_keys, scan, MAX_FINDINGS};

    /// Made-up tokens, put together at run time so secret scanners do not flag this file.
    fn made_up_tokens() -> Vec<String> {
        let a = |n: usize| "aB3dE5gH7jK9".repeat(8)[..n].to_string();
        vec![
            format!("glpat-{}", a(20)),
            format!("AIza{}", a(35)),
            format!("github_pat_{}", a(40)),
            format!("npm_{}", a(36)),
            format!("sk_live_{}", a(24)),
            format!("eyJ{}.eyJ{}.{}", a(20), a(30), a(43)),
        ]
    }

    /// A question keeps what the person decides about readable, and hides keys only.
    #[test]
    fn redact_keys_leaves_addresses_and_folders() {
        let kept =
            "http://192.168.1.20:11434 and nas.local, me@example.org, C:\\Users\\Ann\\models";
        assert_eq!(redact_keys(kept), kept);
        assert_ne!(redact(kept), kept);
        let key = format!("ghp_{}", "a1B2".repeat(9));
        assert!(!redact_keys(&format!("token {key} here")).contains(&key));
        assert!(!redact_keys("Authorization: Bearer abcdef0123456789abcdef")
            .contains("abcdef0123456789"));
        let vars = redact_keys("variables: MODE=fast, DB_PASSWORD=hunter2hunter2, HOST=10.0.0.5");
        assert_eq!(
            vars,
            "variables: MODE=fast, DB_PASSWORD=[REDACTED], HOST=10.0.0.5"
        );
    }

    #[test]
    fn further_token_shapes_are_removed_and_located() {
        for t in made_up_tokens() {
            let (out, n) = redact_counted(&format!("one\nuse {t} here\n"));
            assert_eq!(out, "one\nuse [REDACTED_TOKEN] here\n");
            assert_eq!(n, 1);
            let f = scan(&format!("one\nuse {t} here\n"));
            assert_eq!((f.len(), f[0].line, f[0].rule), (1, 2, "token"));
        }
        // Ordinary words and short look-alikes stay.
        for t in [
            "AIzawa wrote this",
            "glpat-short",
            "eyJ.eyJ.x",
            "npm_install",
        ] {
            assert_eq!(redact_counted(t), (t.to_string(), 0));
        }
    }

    #[test]
    fn scan_keeps_original_line_numbers_and_never_the_text() {
        let key = concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----\nabc\ndef\n-----END ",
            "PRIVATE KEY-----"
        );
        // The value of `password:` is on the next line, so one match crosses a line break.
        let t = format!(
            "{key}\npassword:\nhunter22\nDB_TOKEN = \"abcdefgh\"\nmail a@example.org\n10.1.2.3\n"
        );
        let got: Vec<(usize, &str)> = scan(&t).iter().map(|f| (f.line, f.rule)).collect();
        assert_eq!(
            got,
            vec![
                (1, "private_key"),
                (5, "secret_value"),
                (7, "secret_value"),
                (8, "email"),
                (9, "private_ip")
            ]
        );
        assert!(!format!("{:?}", scan(&t)).contains("hunter22"));
        assert!(scan("nothing here").is_empty());
        assert_eq!(scan(&"a@example.org\n".repeat(1500)).len(), MAX_FINDINGS);
    }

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

    /// Text with Windows line endings (CRLF) is cleaned exactly like the same text with Unix line endings, and the
    /// line endings are kept: no rule depends on how a line ends (CWE-532). Found worth pinning by the community
    /// hub's Windows check of 2026-12-22, where git had checked every text file out with CRLF.
    #[test]
    fn windows_line_endings_are_cleaned_the_same_way() {
        let key = concat!(
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\nabc\n-----END RSA ",
            "PRIVATE KEY-----"
        );
        let mut lines = vec![
            key.to_string(),
            "DB_PASSWORD = \"hunter22x\"".to_string(),
            "export STRIPE_SECRET_KEY=abcdef123".to_string(),
            "Authorization: Bearer abcdefgh1234".to_string(),
            "key sk-ant-0123456789abcdefXYZ end".to_string(),
            "mail a.b@example.org".to_string(),
            "/home/alice/x and C:\\Users\\bob".to_string(),
            "at 192.168.1.20".to_string(),
            "password:".to_string(),
            "hunter22".to_string(),
        ];
        lines.extend(made_up_tokens().into_iter().map(|t| format!("use {t}")));
        let unix = lines.join("\n") + "\n";
        let windows = unix.replace('\n', "\r\n");
        let (out_unix, n_unix) = redact_counted(&unix);
        let (out_windows, n_windows) = redact_counted(&windows);
        // One span per line at least (the home-folder line has two; `password:` and its value are one span).
        assert!(n_unix >= lines.len() - 1, "{n_unix}: {out_unix}");
        assert_eq!(n_windows, n_unix, "{out_windows}");
        assert_eq!(out_windows, out_unix.replace('\n', "\r\n"));
        for secret in [
            "hunter22",
            "abcdef123",
            "abcdefgh1234",
            "example.org",
            "alice",
            "bob",
            "192.168",
        ] {
            assert!(!out_windows.contains(secret), "{secret}");
        }
        let at = |t: &str| scan(t).iter().map(|f| (f.line, f.rule)).collect::<Vec<_>>();
        assert_eq!(at(&windows), at(&unix));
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
