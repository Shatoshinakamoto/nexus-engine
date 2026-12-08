//! File: crates/nexus-sitelearn/src/robots.rs
//!
//! Purpose: a robots.txt parser following RFC 9309 (Robots Exclusion Protocol), plus the common
//! `Crawl-delay` and `Sitemap` extensions. Site learning always obeys it: there is no switch to
//! turn it off.
//!
//! Rules implemented:
//! - Groups start with one or more `User-agent` lines; the group whose agent matches our product
//!   token (`NEXUS-SiteLearn`, case-insensitive) wins, else the `*` group, else everything is allowed.
//! - `Allow` / `Disallow` with `*` wildcards and a `$` end anchor; the longest matching rule wins,
//!   `Allow` wins a tie; an empty `Disallow` allows everything.
//! - Fetch outcome: 2xx = parse; 4xx = no rules (allow all); 5xx or network failure = disallow
//!   all until the next try (RFC 9309 section 2.3.1.4).
//!
//! Inputs: robots.txt text from the site (untrusted), at most [`MAX_ROBOTS_BYTES`].
//! Outputs: [`Robots`] with `allowed(path)` and `crawl_delay_ms`.
//!
//! Security controls:
//! - CWE-400: input size, line count, rule count and pattern length are capped; the wildcard
//!   matcher is the iterative two-pointer algorithm (worst case O(n*m) with both lengths capped),
//!   no regex, no recursion (CWE-1333, CWE-674).
//!
//! Dependencies: std only.

/// Largest robots.txt read (RFC 9309 asks crawlers to read at least 500 KiB).
pub const MAX_ROBOTS_BYTES: usize = 512 * 1024;
/// Most rules kept from the matching group.
const MAX_RULES: usize = 4_096;
/// Longest rule pattern kept.
const MAX_PATTERN: usize = 1_024;

/// One robots.txt group: (user agents, (allow?, pattern) rules, Crawl-delay ms).
type Group = (Vec<String>, Vec<(bool, String)>, Option<u64>);

/// Parsed rules for our user agent.
#[derive(Debug, Clone, PartialEq)]
pub struct Robots {
    /// (allow?, pattern) rules of the chosen group.
    rules: Vec<(bool, String)>,
    /// `true` = refuse every path (robots.txt unreachable / 5xx).
    disallow_all: bool,
    /// Crawl-delay of the chosen group, ms.
    pub crawl_delay_ms: Option<u64>,
    /// Sitemap links listed in the file (any group), at most 32.
    pub sitemaps: Vec<String>,
}

impl Robots {
    /// No rules: everything allowed (robots.txt missing, 4xx).
    pub fn allow_all() -> Self {
        Self {
            rules: Vec::new(),
            disallow_all: false,
            crawl_delay_ms: None,
            sitemaps: Vec::new(),
        }
    }

    /// Everything refused (robots.txt unreachable or 5xx).
    pub fn disallow_all() -> Self {
        Self {
            disallow_all: true,
            ..Self::allow_all()
        }
    }

    /// Parses `text` for the user-agent product token `agent`.
    pub fn parse(text: &str, agent: &str) -> Self {
        let text = if text.len() > MAX_ROBOTS_BYTES {
            // Cut on a char boundary.
            let mut cut = MAX_ROBOTS_BYTES;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            &text[..cut]
        } else {
            text
        };
        let agent = agent.to_ascii_lowercase();
        // Each group: (agents, rules, delay).
        let mut groups: Vec<Group> = Vec::new();
        let mut sitemaps = Vec::new();
        let mut in_agents = false;
        for line in text.lines().take(100_000) {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "user-agent" => {
                    if !in_agents {
                        groups.push((Vec::new(), Vec::new(), None));
                        in_agents = true;
                    }
                    if let Some(g) = groups.last_mut() {
                        g.0.push(value.to_ascii_lowercase());
                    }
                }
                "allow" | "disallow" => {
                    in_agents = false;
                    if let Some(g) = groups.last_mut() {
                        if g.1.len() < MAX_RULES && value.len() <= MAX_PATTERN {
                            g.1.push((key == "allow", value.to_string()));
                        }
                    }
                }
                "crawl-delay" => {
                    in_agents = false;
                    if let (Some(g), Ok(secs)) = (groups.last_mut(), value.parse::<f64>()) {
                        if secs.is_finite() && secs >= 0.0 {
                            g.2 = Some((secs.min(86_400.0) * 1000.0) as u64);
                        }
                    }
                }
                "sitemap" if sitemaps.len() < 32 && value.len() <= 2048 => {
                    sitemaps.push(value.to_string());
                }
                _ => {}
            }
        }
        // RFC 9309 2.2.1: our token beats `*`; several groups for the same agent are merged.
        let pick = |want: &dyn Fn(&str) -> bool| {
            let mut rules = Vec::new();
            let mut delay = None;
            let mut found = false;
            for (agents, r, d) in &groups {
                if agents.iter().any(|a| want(a)) {
                    found = true;
                    rules.extend(r.iter().cloned());
                    delay = delay.or(*d);
                }
            }
            found.then_some((rules, delay))
        };
        let chosen = pick(&|a: &str| a != "*" && agent.starts_with(a) && !a.is_empty())
            .or_else(|| pick(&|a: &str| a == "*"));
        let (mut rules, crawl_delay_ms) = chosen.unwrap_or_default();
        rules.truncate(MAX_RULES);
        Self {
            rules,
            disallow_all: false,
            crawl_delay_ms,
            sitemaps,
        }
    }

    /// `true` when `path_and_query` (e.g. `/a/b?x=1`) may be fetched.
    pub fn allowed(&self, path_and_query: &str) -> bool {
        if self.disallow_all {
            return false;
        }
        // robots.txt itself is always allowed.
        if path_and_query == "/robots.txt" {
            return true;
        }
        let mut best: Option<(usize, bool)> = None;
        for (allow, pat) in &self.rules {
            if pat.is_empty() {
                // `Disallow:` (empty) means nothing is disallowed; `Allow:` empty matches nothing.
                continue;
            }
            if wildcard_match(pat, path_and_query) {
                let len = pat.len();
                best = match best {
                    Some((l, a)) if l > len || (l == len && a) => Some((l, a)),
                    _ => Some((len, *allow)),
                };
            }
        }
        best.map(|(_, a)| a).unwrap_or(true)
    }
}

/// Prefix match with `*` (any run) and a trailing `$` (end of path).
///
/// Security: iterative two-pointer matcher, no backtracking explosion (CWE-1333).
fn wildcard_match(pattern: &str, path: &str) -> bool {
    let (pat, anchored) = match pattern.strip_suffix('$') {
        Some(p) => (p.as_bytes(), true),
        None => (pattern.as_bytes(), false),
    };
    let s = path.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    loop {
        if pi == pat.len() {
            // Pattern used up: unanchored = prefix match done; anchored needs the end of path.
            if !anchored || si == s.len() {
                return true;
            }
        } else if pat[pi] == b'*' {
            star = Some((pi, si));
            pi += 1;
            continue;
        } else if si < s.len() && pat[pi] == s[si] {
            pi += 1;
            si += 1;
            continue;
        }
        // Mismatch: let the last `*` swallow one more byte.
        match star {
            Some((sp, ss)) if ss < s.len() => {
                star = Some((sp, ss + 1));
                pi = sp + 1;
                si = ss + 1;
            }
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UA: &str = "NEXUS-SiteLearn";

    #[test]
    fn rfc9309_examples() {
        let r = Robots::parse(
            "User-agent: *\nDisallow: /private\nAllow: /private/open\nDisallow: /*.php$\nCrawl-delay: 10\n\
             Sitemap: https://example.org/sitemap.xml\n",
            UA,
        );
        assert!(r.allowed("/"));
        assert!(!r.allowed("/private/x"));
        assert!(r.allowed("/private/open/y"));
        assert!(!r.allowed("/a/index.php"));
        assert!(r.allowed("/a/index.php?x=1"));
        assert_eq!(r.crawl_delay_ms, Some(10_000));
        assert_eq!(r.sitemaps.len(), 1);
    }

    #[test]
    fn our_group_beats_star() {
        let r = Robots::parse(
            "User-agent: *\nDisallow: /\n\nUser-agent: nexus-sitelearn\nUser-agent: other\nDisallow: /tmp\n",
            UA,
        );
        assert!(r.allowed("/docs"));
        assert!(!r.allowed("/tmp/a"));
        let blocked = Robots::parse("User-agent: *\nDisallow: /\n", UA);
        assert!(!blocked.allowed("/docs"));
        assert!(blocked.allowed("/robots.txt"));
    }

    #[test]
    fn empty_disallow_and_ties() {
        assert!(Robots::parse("User-agent: *\nDisallow:\n", UA).allowed("/x"));
        let r = Robots::parse("User-agent: *\nDisallow: /a\nAllow: /a\n", UA);
        assert!(r.allowed("/a"), "allow wins a tie");
        assert!(!Robots::disallow_all().allowed("/"));
    }

    #[test]
    fn hostile_patterns_finish_fast() {
        let pat = format!("Disallow: /{}b$", "*a".repeat(400));
        let r = Robots::parse(&format!("User-agent: *\n{pat}\n"), UA);
        let path = format!("/{}", "a".repeat(2000));
        let t = std::time::Instant::now();
        assert!(r.allowed(&path));
        assert!(t.elapsed().as_secs() < 2);
    }
}
