//! File: crates/nexus-redact/src/lib.rs
//!
//! Purpose: one copy of the NEXUS redaction rules, shared by
//! - claude-rust `redact.rs` (service logs, errors, diagnostics; a port of claude-ui `src/shared/redact.ts`, same
//!   rules, same order: [`redact`]),
//! - `nexus pack` (NTI-5: [`redact_counted`] = private-key blocks, secret-named code values, environment-style lines,
//!   then [`redact`]; measured 0 of 11 planted secrets leaking),
//! - the nexus-catdb transcript importer (NTI-84 / NTI-46), so imported agent transcripts are redacted exactly like a
//!   pack,
//! - the coordinator store and the MCP server of claude-rust ([`find_secret`], FQK-13): a text that holds a key, token or
//!   password is refused, not cleaned,
//! - the settings bundles of claude-rust (rule R10 uses [`replace_tokens`]), so there is one list of token shapes.
//!
//! Moved here unchanged from claude-rust core (`redact.rs` and `pack.rs`) on 2026-12-12; the claude-rust modules
//! re-export these functions, and their tests still run against them.
//!
//! Inputs: arbitrary untrusted text. Outputs: the text with sensitive spans replaced by markers (`[REDACTED]`,
//! `[REDACTED_TOKEN]`, `[REDACTED_EMAIL]`, `[USER]`, `[PRIVATE_IP]`, `[REDACTED_PRIVATE_KEY]`).
//!
//! Security: CWE-532 (sensitive data in logs), CWE-200 (exposure), CWE-798 (hard-coded credentials), NIST AU-9.
//! The regex crate runs one search in linear time. [`real_values`] searches again after every name, so it looks at a
//! bounded part of each value; a test runs 1 MiB of the worst inputs through every function (CWE-1333). The JavaScript
//! patterns' `\b`, `\s`, `\d` and `/i` are written out explicitly (ASCII word boundary, JavaScript white space, `[0-9]`,
//! `[Aa]`-style letter classes) so each rule matches exactly what it matches in Node.js. Redaction is best effort.
//!
//! Dependencies: regex.

use regex::Regex;
use std::ops::Range;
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

/// The token shapes of [`redact`]: OpenAI/Anthropic, Hugging Face, GitHub, Slack, AWS access key ids. Rule-for-rule
/// equal to claude-ui `redact.ts`; other shapes go into [`TOKENS`].
const KNOWN_TOKENS: &str = r"(?:sk-(?:ant-)?[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abpr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})(?-u:\b)";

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
        // Well-known token prefixes.
        (format!("{b}{KNOWN_TOKENS}"), "[REDACTED_TOKEN]"),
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
    let out = redact_shapes(text);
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
    Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
        .expect("static pattern")
});

/// A private key without its END line (a paste that was cut): the BEGIN line, header lines such as `DEK-Info: ...`,
/// and at least one line of key data. The BEGIN line alone is not a secret, so code and text that only name it stay.
/// Line breaks may be written as `\n`, as in JSON.
static OPEN_PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:(?:\s|\\[rn])*[A-Za-z-]{2,20}: [^\n\\]{0,200})*(?:(?:\s|\\[rn])*[A-Za-z0-9+/=]{16,})+",
    )
    .expect("static pattern")
});

/// `scheme://user:password@host`. The password must hold a digit, so the examples in most documents
/// (`user:password@`, `<user>:<password>@`, `$USER:$PASS@`) stay. A port with a later `@` in the path is no match,
/// because the password part ends at the first `/`, `?` or `#` (RFC 3986 section 3.2.1).
static URL_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"([A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s/:@?#"'`<>]{0,64}:)(?:[0-9][^\s/?#"'`<>]{0,128}|[^\s/?#"'`<>@${*\[0-9][^\s/?#"'`<>]{0,128}?[0-9][^\s/?#"'`<>]{0,128})@"#,
    )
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

/// Every token shape (group 2): [`KNOWN_TOKENS`], and those that [`redact`] does not know: GitLab (`glpat-`), Google
/// API keys (`AIza`), GitHub fine-grained tokens, npm, PyPI, Docker Hub, Slack legacy tokens and webhook links, Stripe,
/// temporary AWS key ids and JSON Web Tokens (three base64url parts, the first starting `eyJ`, RFC 7519).
///
/// Group 1 is what may stand in front without a word boundary: `_`, an escaped line break or tab (`\n`, as in a pasted
/// JSON log), `\u003d`, or `%3D` in a link.
static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"((?-u:\b)|_|\\[nrt]|\\u[0-9A-Fa-f]{{4}}|%[0-9A-Fa-f]{{2}})({KNOWN_TOKENS}|{})",
        concat!(
            r"gl(?:pat|dt|rt|ptt|cbt|soat)-[A-Za-z0-9_.-]{20,}|AIza[A-Za-z0-9_-]{28,}|github_pat_[A-Za-z0-9_]{22,}",
            r"|npm_[A-Za-z0-9]{28,}|pypi-AgE[A-Za-z0-9_-]{16,}|dckr_[op]at_[A-Za-z0-9_-]{20,}|xox[os]-[A-Za-z0-9-]{10,}",
            r"|https://hooks\.slack\.com/[a-z]+/[A-Za-z0-9/]{20,}|(?:[srp]k_live|[sr]k_test|whsec)_[A-Za-z0-9]{16,}",
            r"|ASIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        )
    ))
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
    let shapes: [(&Regex, &str, &'static str); 4] = [
        (&PRIVATE_KEY, "[REDACTED_PRIVATE_KEY]", "private_key"),
        (&OPEN_PRIVATE_KEY, "[REDACTED_PRIVATE_KEY]", "private_key"),
        (&TOKENS, "${1}[REDACTED_TOKEN]", "token"),
        (&URL_PASSWORD, "${1}[REDACTED]@", "secret_value"),
    ];
    let mut later: Vec<(&Regex, &str, &'static str)> = vec![
        (&CODE_SECRET[0], "${1}\"[REDACTED]\"", "secret_value"),
        (&CODE_SECRET[1], "${1}'[REDACTED]'", "secret_value"),
        (&ENV_SECRET, "${1}[REDACTED]", "secret_value"),
    ];
    later.extend(RULES.iter().zip(NAMES).map(|((re, rep), n)| (re, *rep, n)));
    let breaks = |s: &str| s.bytes().filter(|b| *b == b'\n').count();
    let mut found = Vec::new();
    // Replaces the `spans` of the working copy and notes their lines.
    let mut run = |cur: &str, spans: Vec<(Range<usize>, String)>, rule: &'static str| {
        let mut next = String::with_capacity(cur.len());
        let (mut at, mut line) = (0usize, 1usize);
        for (span, new) in spans {
            let old = &cur[span.clone()];
            next.push_str(&cur[at..span.start]);
            line += breaks(&cur[at..span.start]);
            if !old.contains("[REDACTED") {
                found.push(Finding { line, rule });
            }
            let lost = breaks(old).saturating_sub(breaks(&new));
            next.push_str(&new);
            next.extend(std::iter::repeat_n('\n', lost));
            line += breaks(old);
            at = span.end;
        }
        next.push_str(&cur[at..]);
        next
    };
    let spans = |re: &Regex, rep: &str, cur: &str| -> Vec<(Range<usize>, String)> {
        re.captures_iter(cur)
            .map(|c| {
                let mut new = String::new();
                c.expand(rep, &mut new);
                (c.get(0).expect("group 0 always matches").range(), new)
            })
            .collect()
    };
    let mut cur = text.to_string();
    for (re, rep, rule) in shapes {
        cur = run(&cur, spans(re, rep, &cur), rule);
    }
    for (re, rule) in named_rules() {
        // The line of the name counts, also when the value stands on the next one.
        let values = real_values(re, &cur)
            .map(|(name, value)| {
                let new = format!("{}[REDACTED]", &cur[name.clone()]);
                (name.start..value.end, new)
            })
            .collect();
        cur = run(&cur, values, rule);
    }
    for (re, rep, rule) in later {
        cur = run(&cur, spans(re, rep, &cur), rule);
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

/// Replaces private keys, the [`TOKENS`], passwords in links and [`real_values`]: the first steps of
/// [`redact_counted`], [`redact_keys`] and [`scan`].
fn redact_shapes(text: &str) -> String {
    let out = PRIVATE_KEY.replace_all(text, "[REDACTED_PRIVATE_KEY]");
    let out = OPEN_PRIVATE_KEY.replace_all(&out, "[REDACTED_PRIVATE_KEY]");
    let out = TOKENS.replace_all(&out, "${1}[REDACTED_TOKEN]");
    let mut out = URL_PASSWORD
        .replace_all(&out, "${1}[REDACTED]@")
        .into_owned();
    for (re, _) in named_rules() {
        let mut next = String::with_capacity(out.len());
        let mut at = 0;
        for (_, value) in real_values(re, &out) {
            next.push_str(&out[at..value.start]);
            next.push_str("[REDACTED]");
            at = value.end;
        }
        next.push_str(&out[at..]);
        out = next;
    }
    out
}

/// Replaces every known token shape with `marker` and says how many there were. For callers with markers of their own.
pub fn replace_tokens(text: &str, marker: &str) -> (String, usize) {
    let mut n = 0;
    let out = TOKENS.replace_all(text, |c: &regex::Captures| {
        n += 1;
        format!("{}{marker}", &c[1])
    });
    (out.into_owned(), n)
}

/// A secret name with everything up to its value: `name = value`, `name: value`, `name -> value`, `name is value`,
/// `**name:** value`, `| name | value |`, `{"name": "DB_PASSWORD", "value": "..."}` (also escaped once more, or as
/// YAML), `--password value` and `-u user:value`. [`real_values`] reads the value behind it.
static NAMED_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    // Quotes and Markdown marks around a name or a value. `pass` alone is no table heading: `| 54 tests pass | ... |`.
    let m = r#"[\\"'`*_]{0,5}"#;
    Regex::new(&format!(
        r#"(?i)(?:\bpass{m}\s*[:=]>?{m}\s*{m}|(?:passw(?:or[dt]|d)|passphrase|_pass|pwd|secret|token|(?:api|private|access|secret|signing|encryption|account)[_ -]?key|credentials?)(?:{m}\s*(?:->|:?=>?|[:|])|{m}[\s,]+{m}value{m}\s*:| ist? ){m}\s*{m}|--(?:(?:[a-z-]*-)?(?:password|token|secret)|(?:api|access|secret|private)-key) +|\s(?:-u|--user)[ =]?["']?[a-z0-9_.@-]{{1,64}}:)"#,
    ))
    .expect("static pattern")
});

/// An authorization header up to its value. `Bearer` also counts without the header name.
static AUTH_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:authorization[\\"']{0,3}\s*[:=]\s*[\\"']{0,3}(?:bearer|basic|token)|\bbearer)\s+"#,
    )
    .expect("static pattern")
});

/// The patterns for [`real_values`] with the name of their rule.
fn named_rules() -> [(&'static Regex, &'static str); 2] {
    [(&AUTH_VALUE, "auth_header"), (&NAMED_VALUE, "secret_value")]
}

/// Characters of a value that decide whether it is real.
const LOOK_AT: usize = 128;

/// The places of the names and real values that `re`, a pattern of [`named_rules`], finds in `text`.
///
/// After a name whose value is none, the search goes on right behind the name: in `password=https://h/?token=...` the
/// second name stands inside the value of the first.
///
/// SECURITY: a value is read to its end only when it is real, and then skipped. For every other name the work has a
/// bound ([`LOOK_AT`]), so many names in a row cannot make this slow (CWE-1333).
fn real_values<'a>(
    re: &'a Regex,
    text: &'a str,
) -> impl Iterator<Item = (Range<usize>, Range<usize>)> + 'a {
    let mut at = 0;
    std::iter::from_fn(move || {
        while let Some(m) = re.find_at(text, at) {
            at = m.end();
            let kind = Kind::of(m.as_str());
            let end = value_end(text, at, kind, LOOK_AT);
            if is_real(kind, &text[at..end], text[end..].chars().next()) {
                at = value_end(text, m.end(), kind, usize::MAX);
                return Some((m.range(), m.end()..at));
            }
        }
        None
    })
}

/// Where the value that starts at `at` ends, looking at `most` characters.
fn value_end(text: &str, at: usize, kind: Kind, most: usize) -> usize {
    let part = |c: &char| match kind {
        Kind::Header | Kind::Bearer => c.is_ascii_alphanumeric() || "._~+/=-".contains(*c),
        _ => !c.is_whitespace() && !"\"'`,;".contains(*c),
    };
    let run = |from: usize| -> usize {
        let chars = text[from..].chars().take(most);
        from + chars.take_while(part).map(char::len_utf8).sum::<usize>()
    };
    let mut end = run(at);
    // A password can hold a comma or semicolon. What follows belongs to it unless it is the next `name=value`.
    for _ in 0..3 {
        if kind != Kind::Password || !text[end..].starts_with([',', ';']) {
            break;
        }
        let next = run(end + 1);
        if next == end + 1 || text[end + 1..next].contains(['=', ':']) {
            break;
        }
        end = next;
    }
    end
}

/// How much a name says about the value behind it.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// An authorization header.
    Header,
    /// `Bearer` alone, which can also be a word in a sentence.
    Bearer,
    /// `password`, `passphrase`, `DB_PASS`, `pwd`.
    Password,
    /// `token`, `secret`, a key, `pass`, `-u user:`. Ordinary notes use these words too (`commit token: 73006b6da`).
    Other,
}

impl Kind {
    fn of(name: &str) -> Kind {
        let name = name.to_ascii_lowercase();
        if name.starts_with("authorization") {
            Kind::Header
        } else if name.starts_with("bearer") {
            Kind::Bearer
        } else if ["passw", "passphrase", "_pass", "pwd"]
            .iter()
            .any(|w| name.contains(w))
        {
            Kind::Password
        } else {
            Kind::Other
        }
    }
}

/// True when `value` is long enough for its kind and does not only stand in for a secret.
///
/// @param next the character behind the value.
fn is_real(kind: Kind, value: &str, next: Option<char>) -> bool {
    // Passwords can be short or all digits; behind `token:` such a value is more likely a count or a version.
    let password = kind == Kind::Password;
    let number = value.bytes().all(|b| !b.is_ascii_alphabetic());
    let least = match kind {
        Kind::Password if !number => 4,
        Kind::Bearer => 16,
        _ => 8,
    };
    value.len() >= least
        && (password || !number)
        && !stand_in(password, value, next)
        && match kind {
            Kind::Header => true,
            // `pwd` is also the working folder: `pwd=/srv/app1`.
            Kind::Password => !LENGTH.is_match(value) && !(value.starts_with('/') && wordy(value)),
            Kind::Bearer | Kind::Other => !wordy(value),
        }
}

/// A length or a count behind the word password: `12-character minimum`, `2-factor`.
static LENGTH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]+-[a-z-]+[.:)]?$").expect("static pattern"));

/// True for words, versions, short hex numbers and our own ids: `my-app-secret-v2`, `cl100k_base`, `1024-bit`,
/// `73006b6da`, `th_0123456789abcdef`. Random text changes between upper case, lower case and digits more often.
fn wordy(value: &str) -> bool {
    static PART: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:[a-z]*(?:[A-Z][a-z]{2,})*|[A-Z]+)(?:[0-9]{1,6}[a-z]{0,8})?$|^[0-9]+$")
            .expect("static pattern")
    });
    static OWN_ID: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-z]{2}_[0-9a-f]{16}\b").expect("static pattern"));
    let value = value.trim_end_matches(['.', ':', ')', '*', '|']);
    (value.len() < 12 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        || OWN_ID.is_match(value)
        || value
            .split(['-', '_', '.', '/', ':'])
            .all(|p| PART.is_match(p))
}

/// The start of code: a call, an index or a type (`os.environ[`, `Vec<u8>`).
static CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_.:]*[(\[<]").expect("static pattern"));

/// A value that is no secret by its form: code (a field of a well-known object: `self.token2`), the name of an
/// algorithm (`password: argon2id`), a path or file name (`/run/secrets/db_1`, `ca.pk8`), a place in a secret store
/// (`vault:kv/data/app1`), or a host with its port.
static CODE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:[a-z][a-z0-9_]*::|(?:[Nn]one|null)\b|(?:vault|arn|op):",
        r"|(?:self|this|process|env|os|config|cfg|settings|secrets|args|opts|options|req|request|ctx|std|crate|params|vars)(?:\.|::)",
        r"|(?i:base(?:32|58|64)|sha|argon2|pbkdf2|hkdf|hmac|utf|aes|ed25519|x25519|oauth|[hre]s256)[A-Za-z0-9-]{0,10}$",
        r"|(?:~|\.\.?)?/\S*[._:-]|[A-Za-z]:\\",
        r"|[A-Za-z0-9_./~-]+\.(?:pk8|pem|key|crt|json|toml|ya?ml|txt|env|md|rs|py|[jt]sx?)\b",
        r"|[a-z][a-z0-9.-]*:[0-9]{2,5}$)",
    ))
    .expect("static pattern")
});

/// Words that mark sample text. `your` needs what follows it: four letters alone also come up in random keys.
const SAMPLE_WORDS: [&str; 11] = [
    "example",
    "placeholder",
    "changeme",
    "redacted",
    "dummy",
    "your-",
    "your_",
    "yourkey",
    "yourpass",
    "yoursecret",
    "yourtoken",
];

/// True for sample text: the tail repeats one or two characters (`xxxxxxxx`, `********`), or a word says so.
fn sample(value: &str) -> bool {
    let tail: std::collections::BTreeSet<char> = value.chars().rev().take(8).collect();
    let lower = value.to_ascii_lowercase();
    tail.len() <= 2 || SAMPLE_WORDS.iter().any(|w| lower.contains(w))
}

/// True when `value` stands in for a secret and is not one: a reference (`$TOKEN`, `<token>`, `MY_API_KEY_2`), code, a
/// link, sample text, or a plain word (`password: required`).
///
/// A plain word has no digit and no random mix of upper and lower case. So a password made of letters only passes: it
/// cannot be told from an ordinary word.
fn stand_in(password: bool, value: &str, next: Option<char>) -> bool {
    let upper = value.bytes().filter(u8::is_ascii_uppercase).count();
    let lower = value.bytes().filter(u8::is_ascii_lowercase).count();
    let mixed = value.len() >= 12 && upper * 4 >= value.len() && lower * 4 >= value.len();
    let digits = value.bytes().any(|b| b.is_ascii_digit());
    let env_name = lower == 0
        && value.contains('_')
        && value.starts_with(|c: char| c.is_ascii_uppercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        // A password can look like that too (`ABC_123_XYZ`), so there the name must say what it is.
        && (!password || ["PASS", "PWD", "SECRET"].iter().any(|w| value.contains(w)));
    // A call that is not closed, such as `q1.w2(e3r4`, is code only when its arguments go on behind the value.
    let code = || {
        CALL.find(value).is_some_and(|m| {
            let rest = &value[m.end()..];
            rest.is_empty()
                || rest.contains([')', ']', '>'])
                || next.is_some_and(|c| "\"'`,;".contains(c))
        })
    };
    (!digits && !mixed)
        || env_name
        || code()
        // `:` and `=` are the second half of `::` and `==`.
        || value.starts_with(['$', '<', '{', '%', '*', '[', '(', '&', ':', '='])
        || ["://", "$(", "${"].iter().any(|w| value.contains(w))
        || CODE_VALUE.is_match(value)
        || sample(value)
}

/// The rule by which `text` holds a private key, a token or a password, or `None` (FQK-13).
///
/// For stores that refuse such a text. It leaves out what [`redact_counted`] also replaces but is not a secret (mail
/// addresses, folders, private addresses) and what only stands in for one ([`stand_in`]).
///
/// Security: returns the name of the rule only, so a refusal can say why without repeating the secret (CWE-532).
/// Best effort. These pass: an unknown key format, a password with no name in front of it or made of letters only, and
/// behind `token`, `secret` or `key` a value that looks like words with numbers ([`wordy`]).
pub fn find_secret(text: &str) -> Option<&'static str> {
    // A sample block with only `...` between BEGIN and END holds no key.
    static KEY_DATA: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("[A-Za-z0-9+/=]{16,}").expect("static pattern"));
    if OPEN_PRIVATE_KEY.is_match(text)
        || PRIVATE_KEY
            .find_iter(text)
            .any(|m| KEY_DATA.is_match(m.as_str()))
    {
        return Some("private_key");
    }
    let mut shapes = TOKENS.captures_iter(text).filter_map(|c| c.get(2));
    // Lower-case words can look like a token too (`sk-learn-compatible-api`); a real one has a digit or a capital.
    if shapes.any(|m| {
        let t = m.as_str();
        !sample(t)
            && t[4..]
                .bytes()
                .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
    }) {
        return Some("token");
    }
    if URL_PASSWORD.is_match(text) {
        return Some("secret_value");
    }
    named_rules()
        .into_iter()
        .find(|(re, _)| real_values(re, text).next().is_some())
        .map(|(_, rule)| rule)
}

/// Redacts secrets and personal details (the `nexus pack` redactor); returns the text and how many spans were
/// replaced.
///
/// Order: private-key blocks, [`TOKENS`], passwords in links, authorization headers and values behind secret
/// names ([`real_values`]), secret-named code values, environment-style lines, then the shared `redact` rules
/// (`key=value`, e-mail addresses, home-folder user names, private IPv4).
pub fn redact_counted(text: &str) -> (String, usize) {
    let markers = |s: &str| {
        s.matches("[REDACTED").count()
            + s.matches("[USER]").count()
            + s.matches("[PRIVATE_IP]").count()
    };
    let before = markers(text);
    let step = redact_shapes(text);
    // SECURITY: secret-named values in code and env-style lines (CWE-798 hard-coded credentials, CWE-200).
    let step = redact_secret_lines(&step);
    let out = redact(&step);
    let n = markers(&out).saturating_sub(before);
    (out, n)
}

#[cfg(test)]
mod tests {
    use super::{find_secret, redact, redact_counted, redact_keys, scan, MAX_FINDINGS};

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
            // An encrypted or unusual token: only the header part starts like JSON.
            format!("eyJ{}.{}.{}", a(20), a(30), a(43)),
            format!("pypi-AgE{}", a(60)),
            format!("dckr_pat_{}", a(27)),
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

    /// A key whose END line was cut off is removed as far as it was pasted; a text that only names the BEGIN line
    /// stays as it is.
    #[test]
    fn a_private_key_without_its_end_line_is_removed() {
        let begin = concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----");
        let body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB";
        for text in [
            format!("{begin}\n{body}\n{body}\nthat was it"),
            format!("{begin}\r\nProc-Type: 4,ENCRYPTED\r\n\r\n{body}\r\nthat was it"),
            format!("{{\"key\": \"{begin}\\n{body}\\n\"}}"),
        ] {
            let (out, n) = redact_counted(&text);
            assert_eq!((n, out.contains(body)), (1, false), "{out}");
            assert_eq!(find_secret(&text), Some("private_key"));
            assert_eq!(scan(&text).len(), 1);
        }
        for text in [
            format!("Look for \"{begin}\" at the start of the file."),
            format!("if text.startswith('{begin}'):\n    refuse_the_whole_file(path)"),
        ] {
            assert_eq!(redact_counted(&text), (text.clone(), 0));
            assert_eq!(find_secret(&text), None);
        }
    }

    /// Only the password of a link is hidden, and only when it looks like a real one.
    #[test]
    fn passwords_in_links_are_hidden() {
        for (text, want) in [
            (
                "postgres://app:hunt3r@db:5432/x",
                "postgres://app:[REDACTED]@db:5432/x",
            ),
            ("redis://:9f8e7d6c@cache/0", "redis://:[REDACTED]@cache/0"),
            (
                "https://bot:ab@c1@example.org/r",
                "https://bot:[REDACTED]@example.org/r",
            ),
        ] {
            assert_eq!(redact_counted(text), (want.to_string(), 1));
            assert_eq!(redact_keys(text), want);
            assert_eq!(find_secret(text), Some("secret_value"));
        }
        for text in [
            "https://host:8443/x@y",
            "ssh://git@host:2222/team/repo2.git",
            "postgres://user:password@localhost/db",
            "https://<user>:<token1>@host/",
            "amqp://$USER1:$PASS1@queue",
            "http://[::1]:3000/@scope/pkg",
        ] {
            assert_eq!(redact_keys(text), text);
            assert_eq!(find_secret(text), None, "{text}");
        }
    }

    /// What a store refuses: real values behind a secret name or in a header, in the ways people and programs write
    /// them. The larger generated sets are in claude-rust `canaries.rs`.
    #[test]
    fn find_secret_takes_values_and_not_their_descriptions() {
        for (text, rule) in [
            ("db_password = hunter2x", "secret_value"),
            ("The password is Tr0ub4dor&3.", "secret_value"),
            ("mysql --user app --password s3cr3tpw", "secret_value"),
            (
                concat!(r#"{\"client_"#, r#"secret\": \"9a8b7c6d5e4f\"}"#),
                "secret_value",
            ),
            (
                concat!("password=$X and api_key=9a", "8b7c6d5e4f"),
                "secret_value",
            ),
            (
                concat!("password=https://h/?tok", "en=9a8b7c6d5e4f"),
                "secret_value",
            ),
            (concat!("API_KEY=kQ", "zWvTnRbYpLmXcD"), "secret_value"),
            (
                concat!("cu", "rl -H 'Authorization: Basic YXBwOmh1bnRlcjJ4eA=='"),
                "auth_header",
            ),
            ("send Bearer 0a1b2c3d4e5f60718293 with it", "auth_header"),
            ("Authorization: Bearer abcdefgh1234", "auth_header"),
        ] {
            assert_eq!(find_secret(text), Some(rule), "{text}");
        }
        for text in [
            "Authorization: Bearer <token>",
            "password: ********",
            "password: required, 8-64 characters",
            "password: argon2id",
            "api_key = os.environ[\"SERVICE_KEY_2\"]",
            "token: Option<String>, secret: Vec<u8>",
            "token = self.next_token2()",
            "token: u32::MAX, key = PrivateKey::generate(&X25519)",
            "docker run -v \"$PWD/secrets/p2p_token:/run/secrets/p2p_token:ro\"",
            "sign --token ~/keys/identity.pk8 --secret item-1.secret.json",
            "the password is HKDF-SHA256 over the output",
            "PROBE_PASS=gateway:8090",
            "TOKEN=sk-lm-$(tr -dc a-z0-9 < /dev/urandom | head -c 20)",
            "API_KEY=${API_KEY_2}",
            "set api_key to MY_API_KEY_2",
            "api_key=MY_API_KEY_2",
            "api_key: your-api-key-1234",
            concat!("the key AKIA", "IOSFODNN7EXAMPLE is from the manual"),
            "sk-learn-compatible-estimators",
            "max_tokens: 4096, token: 128000",
            "commit 9f8e7d6c5b4a39281706f5e4d3c2b1a098765432",
            "id 6f1c2a34-58bd-4c1e-9a77-0d5b3e2f1a90",
            "mail ann@example.org, /home/ann/x, 192.168.1.20",
            "password=[REDACTED]",
        ] {
            assert_eq!(find_secret(text), None, "{text}");
        }
    }

    /// A caller with a marker of its own gets the same token list.
    #[test]
    fn replace_tokens_uses_the_callers_marker() {
        let t = format!("ghp_{}", "a1B2".repeat(9));
        let all: Vec<String> = made_up_tokens().into_iter().chain([t]).collect();
        let (out, n) = super::replace_tokens(&all.join("\n"), "[X]");
        assert_eq!((out, n), (vec!["[X]"; all.len()].join("\n"), all.len()));
    }
}
