//! File: claude-rust/core/src/web.rs
//!
//! Purpose: web search and page reading for Develop chats (owner request 2026-12-06, plan DEV-26), the NEXUS
//! counterpart of Claude's web search and Research. Searches go to a search service the person added under
//! Connections (kind `searxng`: a SearXNG instance's JSON API; kind `brave`: the Brave Search API with the person's
//! key). Pages are read only from public https addresses. This module holds the pure rules: the search addresses,
//! the answer parsers, the page address check, the public-address check used before and after DNS, and the HTML to
//! text step. The bridge (web_bridge.rs) and the fetcher (crate::catalog_search) do the requests.
//! Inputs: a query or a page address from the window (untrusted); search answers and pages (untrusted).
//! Outputs: at most 10 results `{title, url, snippet}`; a page's title and plain text (capped).
//!
//! Security controls:
//! - Page addresses: https only, port 443, no user name or password, host names only (no IP literals), and every
//!   address the name resolves to must be public (no loopback, private, link-local, CGNAT, unique-local,
//!   multicast or documentation ranges); the fetcher connects only to the checked addresses and checks again for
//!   each redirect, at most 3 (CWE-918 SSRF, DNS rebinding, CWE-601).
//! - Caps: query 400 characters, answers 2 MiB, page text 60,000 characters, 10 results (CWE-400).
//! - Result links are re-checked (http/https only) and titles cleaned of control and bidi characters (CWE-20,
//!   CWE-451); page text is plain text only (scripts and styles dropped, no HTML reaches the window; CWE-79).
//! - Text from the web is data: the window fences it and labels it as untrusted before a model reads it (OWASP
//!   LLM01 indirect prompt injection).
//!
//! Dependencies: url, serde_json (both already in the crate).

use std::net::IpAddr;

use serde_json::{json, Value};
use url::Url;

/// Longest query, in characters.
pub const MAX_QUERY_CHARS: usize = 400;
/// Most results returned.
pub const MAX_RESULTS: usize = 10;
/// Largest search answer or page read.
pub const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
/// Most characters of page text returned.
pub const MAX_PAGE_CHARS: usize = 60_000;
/// Redirects followed when reading a page.
pub const MAX_REDIRECTS: usize = 3;
/// The Brave Search API's fixed address (kind `brave`).
pub const BRAVE_API: &str = "https://api.search.brave.com/res/v1/web/search";

/// True when `ip` is a public unicast address a page may be read from.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || v.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF 192.0.0/24
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(m));
            }
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || s[0] == 0x2001 && s[1] == 0x0db8 // documentation
                || s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 can reach private IPv4
        }
    }
}

/// Checks a page address: https, port 443, a host name (not an IP literal), no credentials.
/// @errors a short message for the window.
pub fn check_page_url(raw: &str) -> Result<Url, &'static str> {
    let u = Url::parse(raw.trim()).map_err(|_| "That is not a web address.")?;
    if u.scheme() != "https" {
        return Err("Only https pages can be read.");
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Addresses with a user name or password are not read.");
    }
    if u.port().is_some_and(|p| p != 443) {
        return Err("Only the standard https port is allowed.");
    }
    match u.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.to_ascii_lowercase();
            if d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local") || d.ends_with(".internal") || !d.contains('.') {
                return Err("That address is not a public web site.");
            }
        }
        // SECURITY: IP literals skip the name check entirely; public sites have names (CWE-918).
        _ => return Err("Read pages by their web address, not by IP number."),
    }
    if raw.len() > 2_048 {
        return Err("That address is too long.");
    }
    Ok(u)
}

/// Checks a query.
pub fn check_query(raw: &str) -> Result<String, &'static str> {
    let q: String = raw.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string();
    if q.is_empty() {
        return Err("Type something to search for.");
    }
    if q.chars().count() > MAX_QUERY_CHARS {
        return Err("Search text can be at most 400 characters.");
    }
    Ok(q)
}

/// SearXNG JSON search address under a checked connection base (`<base>/search?q=..&format=json`).
pub fn searxng_url(base: &str, q: &str) -> String {
    let mut u = Url::parse(&format!("{}/search", base.trim_end_matches('/'))).expect("checked base");
    u.query_pairs_mut().append_pair("q", q).append_pair("format", "json");
    u.to_string()
}

/// Brave Search API address.
pub fn brave_url(q: &str) -> String {
    let mut u = Url::parse(BRAVE_API).expect("static address");
    u.query_pairs_mut().append_pair("q", q).append_pair("count", "10");
    u.to_string()
}

fn clean(text: &str, max: usize) -> String {
    let s: String = text
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let s = strip_tags(&s);
    s.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(max).collect()
}

fn result(title: &str, url: &str, snippet: &str) -> Option<Value> {
    let u = Url::parse(url).ok()?;
    // SECURITY: only web links reach the window (CWE-601, CWE-79 via javascript: links).
    if u.scheme() != "https" && u.scheme() != "http" {
        return None;
    }
    Some(json!({ "title": clean(title, 200), "url": u.to_string(), "snippet": clean(snippet, 400) }))
}

/// Results from a SearXNG answer (`results: [{title, url, content}]`).
pub fn parse_searxng(text: &str) -> Option<Vec<Value>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let list = v.get("results")?.as_array()?;
    Some(
        list.iter()
            .filter_map(|r| {
                result(
                    r.get("title").and_then(Value::as_str).unwrap_or(""),
                    r.get("url").and_then(Value::as_str)?,
                    r.get("content").and_then(Value::as_str).unwrap_or(""),
                )
            })
            .take(MAX_RESULTS)
            .collect(),
    )
}

/// Results from a Brave answer (`web.results: [{title, url, description}]`).
pub fn parse_brave(text: &str) -> Option<Vec<Value>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let list = v.get("web")?.get("results")?.as_array()?;
    Some(
        list.iter()
            .filter_map(|r| {
                result(
                    r.get("title").and_then(Value::as_str).unwrap_or(""),
                    r.get("url").and_then(Value::as_str)?,
                    r.get("description").and_then(Value::as_str).unwrap_or(""),
                )
            })
            .take(MAX_RESULTS)
            .collect(),
    )
}

/// Removes tags (keeps their text); a small state machine, no regex backtracking (ReDoS-safe).
fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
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
    out
}

fn decode_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&amp;", "&")
}

/// Drops `<tag ...> ... </tag>` blocks (script, style, ...), case-insensitively, without regex.
fn drop_blocks(html: &str, tag: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let open = format!("<{tag}");
    let close = format!("</{tag}");
    let mut out = String::with_capacity(html.len());
    let mut i = 0;
    while let Some(start) = lower[i..].find(&open).map(|p| p + i) {
        out.push_str(&html[i..start]);
        match lower[start..].find(&close).map(|p| p + start) {
            Some(end) => {
                i = lower[end..].find('>').map_or(lower.len(), |p| end + p + 1);
            }
            None => {
                i = lower.len();
            }
        }
    }
    if i < html.len() {
        out.push_str(&html[i..]);
    }
    out
}

/// A page's title and readable text: scripts, styles and other non-content blocks dropped, tags removed, entities
/// decoded, whitespace folded, block ends kept as line breaks; capped at [`MAX_PAGE_CHARS`].
pub fn html_to_text(html: &str) -> (String, String) {
    let lower = html.to_ascii_lowercase();
    let title = match (lower.find("<title"), lower.find("</title>")) {
        (Some(a), Some(b)) if b > a => {
            let start = lower[a..].find('>').map_or(b, |p| a + p + 1).min(b);
            clean(&decode_entities(&html[start..b]), 200)
        }
        _ => String::new(),
    };
    let mut body = html.to_string();
    for t in ["script", "style", "noscript", "svg", "template", "title", "head", "nav", "footer"] {
        body = drop_blocks(&body, t);
    }
    // Block ends become line breaks so paragraphs stay apart.
    let mut marked = String::with_capacity(body.len());
    let lb = body.to_ascii_lowercase();
    let mut last = 0;
    for (i, _) in lb.match_indices('<') {
        let rest = &lb[i..];
        if ["</p", "<br", "</h", "</li", "</div", "</tr", "</pre", "</section", "</article"].iter().any(|t| rest.starts_with(t)) {
            marked.push_str(&body[last..i]);
            marked.push('\n');
            last = i;
        }
    }
    marked.push_str(&body[last..]);
    let text = decode_entities(&strip_tags(&marked));
    let mut out = String::new();
    for line in text.lines() {
        let l = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if !l.is_empty() {
            out.push_str(&l);
            out.push('\n');
        }
        if out.len() > MAX_PAGE_CHARS * 4 {
            break;
        }
    }
    let text: String = out
        .chars()
        .filter(|c| !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(MAX_PAGE_CHARS)
        .collect();
    (title, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_https_names_are_read() {
        assert!(check_page_url("https://example.com/a?b=1").is_ok());
        for bad in [
            "http://example.com",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://intranet/",
            "https://example.com:8443/",
            "https://u:p@example.com/",
            "file:///etc/passwd",
            "https://printer.local/",
            "https://metadata.google.internal/",
        ] {
            assert!(check_page_url(bad).is_err(), "{bad}");
        }
        for ip in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1"] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["93.184.216.34", "2606:2800:220:1::1"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn search_answers_are_cleaned() {
        let s = parse_searxng(r#"{"results":[{"title":"A <b>t</b>","url":"https://a.example/x","content":"c"},{"title":"bad","url":"javascript:alert(1)"}]}"#).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0]["title"], "A t");
        let b = parse_brave(r#"{"web":{"results":[{"title":"T\u202e","url":"https://b.example","description":"d"}]}}"#).unwrap();
        assert_eq!(b[0]["title"], "T");
        assert!(searxng_url("https://s.example", "a&b=c").ends_with("/search?q=a%26b%3Dc&format=json"));
        assert!(brave_url("x").starts_with(BRAVE_API));
        assert!(check_query("").is_err());
        assert!(check_query(&"x".repeat(401)).is_err());
    }

    #[test]
    fn html_becomes_plain_text() {
        let (t, x) = html_to_text("<html><head><title>Hi &amp; bye</title><script>evil()</script></head><body><nav>menu</nav><p>One</p><p>Two &lt;b&gt;</p><style>p{}</style><SCRIPT>x</SCRIPT></body></html>");
        assert_eq!(t, "Hi & bye");
        assert_eq!(x, "One\nTwo <b>\n");
        assert!(!x.contains("evil") && !x.contains("menu"));
        let (_, big) = html_to_text(&"<p>word</p>".repeat(30_000));
        assert!(big.chars().count() <= MAX_PAGE_CHARS);
    }
}
