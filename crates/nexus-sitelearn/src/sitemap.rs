//! File: crates/nexus-sitelearn/src/sitemap.rs
//!
//! Purpose: reads sitemaps (sitemaps.org protocol: `<urlset>` with `<url><loc>`/`<lastmod>`,
//! `<sitemapindex>` with `<sitemap><loc>`, and plain-text sitemaps with one link per line), so a
//! site's own list of pages seeds the crawl, and `<lastmod>` lets a refresh skip pages that have
//! not changed since they were learned, without sending any request for them.
//!
//! Inputs: sitemap text from the site (untrusted), at most [`MAX_SITEMAP_BYTES`].
//! Outputs: [`Sitemap`] (page links with optional lastmod in ms, child sitemap links).
//!
//! Security controls:
//! - XML is scanned for a fixed set of tags only: no DTD, no entity expansion beyond the five
//!   predefined entities, no external references, so XXE and billion-laughs are impossible
//!   (CWE-611, CWE-776).
//! - CWE-400: entries capped at [`MAX_ENTRIES`] (the protocol's own 50,000 limit), single pass.
//! - Links found here go through the same `check_url` + scope + address checks as any other link
//!   (CWE-918); this module only extracts text.
//!
//! Dependencies: std only.

/// Largest sitemap read (the protocol allows 50 MiB uncompressed; NEXUS reads 10 MiB).
pub const MAX_SITEMAP_BYTES: u64 = 10 * 1024 * 1024;
/// Most entries taken from one sitemap.
pub const MAX_ENTRIES: usize = 50_000;

/// A parsed sitemap.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Sitemap {
    /// Page links with `<lastmod>` (ms since the epoch) when given and valid.
    pub urls: Vec<(String, Option<i64>)>,
    /// Child sitemaps (from a `<sitemapindex>`).
    pub sitemaps: Vec<String>,
}

/// Parses a sitemap (XML or plain text).
pub fn parse(body: &str) -> Sitemap {
    let mut out = Sitemap::default();
    let trimmed = body.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('<') {
        // Plain-text sitemap: one absolute link per line.
        for line in trimmed.lines().take(MAX_ENTRIES) {
            let l = line.trim();
            if l.starts_with("http://") || l.starts_with("https://") {
                out.urls.push((l.to_string(), None));
            }
        }
        return out;
    }
    let is_index = trimmed.contains("<sitemapindex");
    let block = if is_index { "sitemap" } else { "url" };
    let open = format!("<{block}");
    let close = format!("</{block}>");
    let mut rest = trimmed;
    let mut n = 0usize;
    while let Some(start) = find_tag(rest, &open) {
        let after = &rest[start..];
        let Some(end) = after.find(&close) else { break };
        let item = &after[..end];
        rest = &after[end + close.len()..];
        n += 1;
        if n > MAX_ENTRIES {
            break;
        }
        let Some(loc) = inner(item, "loc") else {
            continue;
        };
        let loc = unescape(loc.trim());
        if is_index {
            out.sitemaps.push(loc);
        } else {
            let lastmod = inner(item, "lastmod").and_then(|d| parse_w3c_date(d.trim()));
            out.urls.push((loc, lastmod));
        }
    }
    out
}

/// Finds `<tag` followed by `>` or whitespace (so `<url` does not match `<urlset`).
fn find_tag(s: &str, open: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(p) = s[from..].find(open) {
        let at = from + p;
        match s.as_bytes().get(at + open.len()) {
            Some(b'>') | Some(b' ') | Some(b'\n') | Some(b'\r') | Some(b'\t') => return Some(at),
            _ => from = at + open.len(),
        }
    }
    None
}

/// Text between `<name>` and `</name>` (CDATA unwrapped).
fn inner<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let a = s.find(&open)? + open.len();
    let b = s[a..].find(&close)? + a;
    let v = &s[a..b];
    Some(
        v.strip_prefix("<![CDATA[")
            .and_then(|x| x.strip_suffix("]]>"))
            .unwrap_or(v),
    )
}

/// The five predefined XML entities only (no DTD entities: CWE-776).
fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Parses a W3C datetime (`YYYY`, `YYYY-MM`, `YYYY-MM-DD`, `YYYY-MM-DDThh:mm[:ss[.f]]TZD`) to ms
/// since the Unix epoch (UTC). Invalid or pre-1970 dates give `None`.
pub fn parse_w3c_date(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |a: usize, n: usize| -> Option<i64> {
        let part = s.get(a..a + n)?;
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let year = num(0, 4)?;
    let month = if b.get(4) == Some(&b'-') {
        num(5, 2)?
    } else {
        1
    };
    let day = if b.get(7) == Some(&b'-') {
        num(8, 2)?
    } else {
        1
    };
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (mut hh, mut mm, mut ss, mut off_min) = (0i64, 0i64, 0i64, 0i64);
    if b.get(10) == Some(&b'T') {
        hh = num(11, 2)?;
        mm = num(14, 2)?;
        let mut i = 16;
        if b.get(16) == Some(&b':') {
            ss = num(17, 2)?;
            i = 19;
            if b.get(19) == Some(&b'.') {
                i = 20;
                while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
                    i += 1;
                }
            }
        }
        match b.get(i) {
            Some(b'Z') | None => {}
            Some(sign @ (b'+' | b'-')) => {
                let oh = num(i + 1, 2)?;
                let om = num(i + 4, 2)?;
                off_min = (oh * 60 + om) * if *sign == b'+' { 1 } else { -1 };
            }
            _ => return None,
        }
        if hh > 23 || mm > 59 || ss > 60 {
            return None;
        }
    }
    let days = days_from_civil(year, month, day);
    Some(((days * 86_400 + hh * 3600 + mm * 60 + ss) - off_min * 60) * 1000)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlset_and_index() {
        let x = r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.org/a?x=1&amp;y=2</loc><lastmod>2026-11-01</lastmod></url>
  <url>
    <loc><![CDATA[https://example.org/b]]></loc>
    <lastmod>2026-11-02T10:00:00+01:00</lastmod>
  </url>
  <url><loc>https://example.org/c</loc><lastmod>not a date</lastmod></url>
</urlset>"#;
        let s = parse(x);
        assert_eq!(s.urls.len(), 3);
        assert_eq!(s.urls[0].0, "https://example.org/a?x=1&y=2");
        assert_eq!(s.urls[0].1, Some(1_793_491_200_000));
        assert_eq!(s.urls[1].1, Some(1_793_610_000_000));
        assert_eq!(s.urls[2].1, None);
        let idx = parse(
            "<sitemapindex><sitemap><loc>https://example.org/s1.xml</loc></sitemap></sitemapindex>",
        );
        assert_eq!(idx.sitemaps, vec!["https://example.org/s1.xml".to_string()]);
        assert!(idx.urls.is_empty());
    }

    #[test]
    fn text_sitemap_and_hostile_xml() {
        let t = parse("https://example.org/a\nnot a link\nhttps://example.org/b\n");
        assert_eq!(t.urls.len(), 2);
        // DTD entities are never expanded (no billion laughs, no XXE).
        let evil = r#"<!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><urlset><url><loc>&b;</loc></url></urlset>"#;
        assert_eq!(parse(evil).urls[0].0, "&b;");
        let unclosed = parse("<urlset><url><loc>https://x.org/");
        assert!(unclosed.urls.is_empty());
    }

    #[test]
    fn dates() {
        assert_eq!(parse_w3c_date("1970-01-01"), Some(0));
        assert_eq!(
            parse_w3c_date("2000-02-29T00:00:00Z"),
            Some(951_782_400_000)
        );
        assert_eq!(parse_w3c_date("2026"), Some(1_767_225_600_000));
        assert_eq!(parse_w3c_date("2026-13-01"), None);
        assert_eq!(parse_w3c_date("1969-12-31"), None);
    }
}
