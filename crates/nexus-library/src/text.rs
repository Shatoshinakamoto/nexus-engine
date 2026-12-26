//! File: crates/nexus-library/src/text.rs
//!
//! Purpose: small text helpers for remote answers: control-character removal, whitespace collapsing,
//! character caps, crude tag stripping for summaries, and the HTTPS host allow-list check.
//!
//! Security: remote strings are untrusted; control characters (log injection, CWE-117) are removed and every
//! field is capped (CWE-400). `https_on_hosts` refuses any link that is not HTTPS on a listed host (CWE-918).

use url::Url;

/// Removes control characters, collapses runs of whitespace and keeps at most `max` characters.
pub(crate) fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut space = false;
    let mut n = 0usize;
    for c in s.chars() {
        if c.is_whitespace() || c.is_control() {
            space = !out.is_empty();
            continue;
        }
        if n >= max {
            break;
        }
        if space {
            out.push(' ');
            n += 1;
            space = false;
            if n >= max {
                break;
            }
        }
        out.push(c);
        n += 1;
    }
    out
}

/// Drops `<...>` tags (summaries from HTML/JATS fields), then [`clean`]s.
pub(crate) fn strip_tags(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max.saturating_mul(4)));
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    clean(&out, max)
}

/// Turns HTML-ish text from a source into plain text: drop tags, decode the common character references, then drop
/// tags that were only visible after decoding (Europe PMC sends titles such as `&lt;i&gt;Name&lt;/i&gt;`), and cap.
///
/// Security: the result is plain text for a terminal or a React text node; it is never put into HTML unescaped, and
/// `clean` (via `strip_tags`) removes control characters so a title cannot carry terminal escapes (CWE-150).
pub(crate) fn plain_text(s: &str, max: usize) -> String {
    let first = strip_tags(s, max.saturating_mul(4));
    let t = strip_tags(&decode_entities(&first), max.saturating_mul(2));
    // Inline tags leave a space before punctuation ("<i>x</i>." -> "x ."); close it again.
    let t = t
        .replace(" .", ".")
        .replace(" ,", ",")
        .replace(" ;", ";")
        .replace(" :", ":");
    clean(&t, max)
}

/// Decodes `&amp; &lt; &gt; &quot; &apos; &#NN; &#xNN;`; anything else is left as written. Bounded: one pass, each
/// reference at most 10 characters (CWE-400).
pub(crate) fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let end = tail
            .char_indices()
            .take(12)
            .find(|&(_, c)| c == ';')
            .map(|(j, _)| j);
        let decoded = end.and_then(|j| {
            let name = &tail[1..j];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => {
                    let num = if let Some(h) =
                        name.strip_prefix("#x").or_else(|| name.strip_prefix("#X"))
                    {
                        u32::from_str_radix(h, 16).ok()
                    } else if let Some(d) = name.strip_prefix('#') {
                        d.parse::<u32>().ok()
                    } else {
                        None
                    };
                    num.and_then(char::from_u32)
                }
            };
            c.map(|c| (c, j))
        });
        match decoded {
            Some((c, j)) => {
                out.push(c);
                rest = &tail[j + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `true` when `raw` is an HTTPS link without credentials whose host is `host` or a sub-domain of one of `hosts`.
pub(crate) fn https_on_hosts(raw: &str, hosts: &[String]) -> bool {
    let Ok(u) = Url::parse(raw) else {
        return false;
    };
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    let Some(h) = u.host_str() else {
        return false;
    };
    let h = h.to_ascii_lowercase();
    hosts.iter().any(|a| {
        let a = a.to_ascii_lowercase();
        h == a || h.ends_with(&format!(".{a}"))
    })
}

/// Percent-encodes a query value (RFC 3986 unreserved characters kept).
pub(crate) fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A file-format label from a file name or media type (lower case, at most 16 characters).
pub(crate) fn format_label(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let lower = lower.split(['?', '#']).next().unwrap_or("");
    for (suffix, label) in [
        (".jsonl.gz", "jsonl.gz"),
        (".csv.gz", "csv.gz"),
        (".tar.gz", "tar.gz"),
        (".json", "json"),
        (".jsonl", "jsonl"),
        (".csv", "csv"),
        (".tsv", "tsv"),
        (".parquet", "parquet"),
        (".arrow", "arrow"),
        (".txt", "txt"),
        (".md", "md"),
        (".html", "html"),
        (".htm", "html"),
        (".pdf", "pdf"),
        (".epub", "epub"),
        (".xml", "xml"),
        (".zip", "zip"),
        (".gz", "gz"),
        (".sql", "sql"),
    ] {
        if lower.ends_with(suffix) {
            return label.to_string();
        }
    }
    match lower {
        "application/pdf" => "pdf".into(),
        "application/epub+zip" => "epub".into(),
        "text/plain" => "txt".into(),
        "text/html" => "html".into(),
        _ => "other".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_decodes_then_strips() {
        assert_eq!(
            plain_text("Reads in &lt;i&gt;Dendrobium&lt;/i&gt; &amp; more", 100),
            "Reads in Dendrobium & more"
        );
        assert_eq!(plain_text("a &#x41;&#66; &bogus; &", 100), "a AB &bogus; &");
        assert_eq!(plain_text("x\u{1b}[2J", 100), "x [2J");
    }

    #[test]
    fn clean_caps_and_collapses() {
        assert_eq!(clean("  a\n\tb\u{1b}[31m  c ", 100), "a b [31m c");
        assert_eq!(clean("abcdef", 3), "abc");
        // A huge cap must not overflow the capacity hint (found by the live learn run, 2026-12-26).
        assert_eq!(strip_tags("<p>a</p>", usize::MAX), "a");
    }

    #[test]
    fn hosts_must_match_and_be_https() {
        let hosts = vec!["archive.org".to_string()];
        assert!(https_on_hosts(
            "https://archive.org/download/x/y.txt",
            &hosts
        ));
        assert!(https_on_hosts("https://ia800.us.archive.org/x", &hosts));
        assert!(!https_on_hosts("http://archive.org/x", &hosts));
        assert!(!https_on_hosts("https://evilarchive.org/x", &hosts));
        assert!(!https_on_hosts("https://u:p@archive.org/x", &hosts));
    }

    #[test]
    fn strip_and_encode() {
        assert_eq!(strip_tags("<p>Hello <b>world</b></p>", 50), "Hello world");
        assert_eq!(enc("a b&c"), "a%20b%26c");
        assert_eq!(format_label("Book.PDF?x=1"), "pdf");
    }
}
