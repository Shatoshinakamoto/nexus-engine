//! File: claude-rust/core/src/credit_match.rs
//!
//! Purpose: Develop › Credits, plan DEV-12 ("credits beyond links"). Finds code that was copied from an upstream
//! file into the attached project folder, so the person can credit it even when no link or attribution line was
//! left behind. Uses winnowing fingerprints (Schleimer, Wilkerson and Aiken, "Winnowing: local algorithms for
//! document fingerprinting", SIGMOD 2003; the method behind MOSS).
//!
//! Inputs (all untrusted): a URL the person typed, the text an allow-listed host returns, that host's robots.txt,
//! and the project's own files (read through crate::workspace, which keeps reads inside the attached folder).
//! Outputs: a normalised raw-file address, a robots decision, and per-file matches (path, line ranges, score).
//!
//! Security controls:
//! - Host allow-list (CWE-918 SSRF, NIST SC-7): only public code hosts; https only; no user info, port or query.
//!   Blob/source pages are rewritten to the host's raw-file address so no HTML is parsed.
//! - robots.txt is honoured (owner's "robots-aware" rule): a Disallow for `*` or `NEXUS-Desktop` refuses the fetch.
//! - Size caps on every input (CWE-400): the upstream file, the local bytes compared, the number of matches.
//! - Pure functions, no I/O here: the bridge does the fetching through the no-redirect https client.
//! - The rolling hash is NOT a security function (no integrity claim rests on it); collisions only cost a false
//!   match that the person reviews before any credit is confirmed.
//!
//! Dependencies: url (already used by the crate) for parsing; std only otherwise.

use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use url::Url;

/// Characters per k-gram after normalising. Matches shorter than this are noise (names, keywords).
pub const K: usize = 30;
/// Winnowing window. Any shared run of at least K + W - 1 normalised characters is always detected.
pub const W: usize = 20;
/// Largest upstream file read (512 KiB).
pub const MAX_UPSTREAM_BYTES: usize = 512 * 1024;
/// Largest robots.txt read (64 KiB; Google's limit is 500 KiB, but code hosts' files are a few KiB).
pub const MAX_ROBOTS_BYTES: usize = 64 * 1024;
/// Local bytes compared at most (24 MiB).
pub const MAX_LOCAL_BYTES: usize = 24 * 1024 * 1024;
/// Most files reported.
pub const MAX_MATCHES: usize = 25;
/// Fewest shared fingerprints that count as a match (about 3 x 30 characters).
pub const MIN_SHARED: usize = 3;
/// The User-agent token we answer to in robots.txt (the same as the fetcher's header).
pub const ROBOTS_AGENT: &str = "nexus-desktop";

/// Hosts the comparison may fetch from, with why each is there (docs/files/develop-board.md lists them too).
pub const SOURCE_HOSTS: &[&str] = &[
    "raw.githubusercontent.com",  // GitHub raw files (github.com blob links are rewritten here)
    "gist.githubusercontent.com", // GitHub gists, raw
    "gitlab.com",                 // GitLab, /-/raw/ paths only
    "codeberg.org",               // Codeberg (Forgejo), /raw/ paths only
    "gitea.com",                  // Gitea, /raw/ paths only
];

/// Turns what the person pasted into the raw-file address to fetch.
///
/// Accepts github.com `/{o}/{r}/blob/{ref}/{path}`, raw.githubusercontent.com, gist.githubusercontent.com,
/// gitlab.com `/-/blob/` or `/-/raw/`, and codeberg.org / gitea.com `/src/` or `/raw/` addresses.
///
/// Security: https only, no user info, no port, no query; host must be on [`SOURCE_HOSTS`] after rewriting
/// (CWE-918). `..` segments are refused (they are normalised by the URL parser, but a raw path never needs them).
pub fn raw_source_url(raw: &str) -> Result<Url, &'static str> {
    let raw = raw.trim();
    if raw.len() > 2_048 {
        return Err("That address is too long.");
    }
    let u = Url::parse(raw).map_err(|_| "That is not a web address.")?;
    if u.scheme() != "https" {
        return Err("Use an https address.");
    }
    // SECURITY: no credentials in the address, no odd ports, no query strings (CWE-918, CWE-522).
    if !u.username().is_empty() || u.password().is_some() || u.port().is_some() || u.query().is_some() {
        return Err("Use a plain https address to one file (no user name, port or query).");
    }
    if raw.contains("/../") || raw.contains("/./") || raw.contains('\\') {
        return Err("That address has path tricks in it.");
    }
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    let segs: Vec<&str> = u.path_segments().map(|s| s.filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    let rewritten = match host.as_str() {
        "github.com" => {
            // /{owner}/{repo}/blob/{ref}/{path...}
            if segs.len() >= 5 && segs[2] == "blob" {
                format!("https://raw.githubusercontent.com/{}/{}/{}", segs[0], segs[1], segs[3..].join("/"))
            } else {
                return Err("Use a GitHub link to one file (…/blob/branch/path).");
            }
        }
        "raw.githubusercontent.com" | "gist.githubusercontent.com" => {
            if segs.len() < 3 {
                return Err("That is not a link to one file.");
            }
            u.as_str().split('#').next().unwrap_or("").to_string()
        }
        "gitlab.com" => {
            let pos = segs.iter().position(|s| *s == "-");
            match pos {
                Some(i) if i >= 2 && segs.len() > i + 3 && (segs[i + 1] == "blob" || segs[i + 1] == "raw") => {
                    format!("https://gitlab.com/{}/-/raw/{}", segs[..i].join("/"), segs[i + 2..].join("/"))
                }
                _ => return Err("Use a GitLab link to one file (…/-/blob/branch/path)."),
            }
        }
        "codeberg.org" | "gitea.com" => {
            if segs.len() >= 6 && (segs[2] == "src" || segs[2] == "raw") {
                format!("https://{host}/{}/{}/raw/{}", segs[0], segs[1], segs[3..].join("/"))
            } else {
                return Err("Use a link to one file (…/src/branch/name/path).");
            }
        }
        _ => return Err("Only GitHub, GitLab, Codeberg and Gitea file links can be compared."),
    };
    let out = Url::parse(&rewritten).map_err(|_| "That is not a web address.")?;
    // SECURITY: re-check the host after rewriting (defence in depth, CWE-918).
    if !SOURCE_HOSTS.contains(&out.host_str().unwrap_or("")) {
        return Err("Only GitHub, GitLab, Codeberg and Gitea file links can be compared.");
    }
    Ok(out)
}

/// The robots.txt address for a checked source URL.
pub fn robots_url(u: &Url) -> String {
    format!("https://{}/robots.txt", u.host_str().unwrap_or(""))
}

/// Whether `path` may be fetched under `robots` (RFC 9309): the group for our agent if any, else `*`; the longest
/// matching Allow/Disallow rule wins, Allow on a tie; `*` and a final `$` are understood. An empty file, or one
/// with no group for us, allows everything.
pub fn robots_allows(robots: &str, path: &str) -> bool {
    // Collect the rules of the groups that name our agent, and of the `*` groups.
    let mut ours: Vec<(bool, String)> = Vec::new();
    let mut star: Vec<(bool, String)> = Vec::new();
    let mut agents: Vec<String> = Vec::new();
    let mut in_rules = false;
    for line in robots.lines().take(10_000) {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "user-agent" => {
                if in_rules {
                    agents.clear();
                    in_rules = false;
                }
                agents.push(v.to_ascii_lowercase());
            }
            "allow" | "disallow" => {
                in_rules = true;
                if v.is_empty() {
                    continue; // "Disallow:" with nothing allows all.
                }
                let rule = (k == "allow", v.to_string());
                if agents.iter().any(|a| a == ROBOTS_AGENT) {
                    ours.push(rule.clone());
                }
                if agents.iter().any(|a| a == "*") {
                    star.push(rule);
                }
            }
            _ => {}
        }
    }
    let rules = if ours.is_empty() { &star } else { &ours };
    let mut best: Option<(usize, bool)> = None;
    for (allow, pat) in rules {
        if robots_match(pat, path) {
            let len = pat.len();
            best = match best {
                Some((l, a)) if l > len || (l == len && a) => Some((l, a)),
                _ => Some((len, *allow)),
            };
        }
    }
    best.map(|(_, a)| a).unwrap_or(true)
}

/// Robots pattern match: `*` is any run of characters, a final `$` anchors the end, otherwise a prefix match.
/// Iterative (no regex, no backtracking blow-up: O(len(pat) * len(path)), CWE-1333).
fn robots_match(pat: &str, path: &str) -> bool {
    let (pat, anchored) = match pat.strip_suffix('$') {
        Some(p) => (p, true),
        None => (pat, false),
    };
    let p: Vec<char> = pat.chars().collect();
    let s: Vec<char> = path.chars().collect();
    // dp[j]: pattern prefix of length i matches path prefix of length j.
    let mut dp = vec![false; s.len() + 1];
    dp[0] = true;
    for &c in &p {
        let mut next = vec![false; s.len() + 1];
        if c == '*' {
            let mut any = false;
            for j in 0..=s.len() {
                any |= dp[j];
                next[j] = any;
            }
        } else {
            for j in 1..=s.len() {
                next[j] = dp[j - 1] && s[j - 1] == c;
            }
        }
        dp = next;
    }
    if anchored {
        dp[s.len()]
    } else {
        dp.iter().any(|&b| b)
    }
}

/// One selected fingerprint: the hash and the 1-based line where its k-gram starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Print {
    pub hash: u64,
    pub line: u32,
}

/// Winnowing fingerprints of `text`: whitespace is dropped and letters lower-cased, so re-indenting or
/// re-wrapping does not hide a copy. (Renamed identifiers do hide it; see the docs' limitations.)
pub fn fingerprints(text: &str) -> Vec<Print> {
    // Normalise: (char, line) for each kept character.
    let mut chars: Vec<(char, u32)> = Vec::with_capacity(text.len());
    let mut line = 1u32;
    for c in text.chars() {
        if c == '\n' {
            line = line.saturating_add(1);
        }
        if c.is_whitespace() {
            continue;
        }
        for l in c.to_lowercase() {
            chars.push((l, line));
        }
    }
    if chars.len() < K {
        return Vec::new();
    }
    // Rolling hash over K characters (Rabin-Karp, wrapping arithmetic modulo 2^64).
    const B: u64 = 1_000_003;
    let mut pow = 1u64;
    for _ in 1..K {
        pow = pow.wrapping_mul(B);
    }
    let mut hashes: Vec<(u64, u32)> = Vec::with_capacity(chars.len() - K + 1);
    let mut h = 0u64;
    for (i, (c, _)) in chars.iter().enumerate() {
        if i >= K {
            h = h.wrapping_sub((chars[i - K].0 as u64).wrapping_mul(pow));
        }
        h = h.wrapping_mul(B).wrapping_add(*c as u64);
        if i + 1 >= K {
            // Mix so nearby k-grams spread over the whole range (splitmix64 finaliser).
            let mut z = h;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            hashes.push((z, chars[i + 1 - K].1));
        }
    }
    // Robust winnowing: in each window of W hashes keep the minimum (rightmost on ties), once.
    let mut out = Vec::new();
    let mut last: Option<usize> = None;
    let win = W.min(hashes.len());
    for start in 0..=hashes.len() - win {
        let mut m = start;
        for j in start..start + win {
            if hashes[j].0 <= hashes[m].0 {
                m = j;
            }
        }
        if last != Some(m) {
            out.push(Print { hash: hashes[m].0, line: hashes[m].1 });
            last = Some(m);
        }
    }
    out
}

/// Compares local files with one upstream text. `files` is (relative path, text). Returns JSON:
/// `{ upstreamPrints, matches: [{path, shared, score, lines: [[from, to], …]}], filesCompared, truncated }`,
/// best score first. `score` is the share of the upstream file's fingerprints found in that local file (0-1).
pub fn compare(upstream: &str, files: &[(String, String)]) -> Value {
    let up = fingerprints(upstream);
    let up_set: HashSet<u64> = up.iter().map(|p| p.hash).collect();
    let mut matches: Vec<(String, usize, f64, Vec<(u32, u32)>)> = Vec::new();
    if !up_set.is_empty() {
        for (path, text) in files {
            let mut shared: HashSet<u64> = HashSet::new();
            let mut lines: BTreeMap<u32, ()> = BTreeMap::new();
            for p in fingerprints(text) {
                if up_set.contains(&p.hash) {
                    shared.insert(p.hash);
                    lines.insert(p.line, ());
                }
            }
            if shared.len() < MIN_SHARED {
                continue;
            }
            // Merge matched start lines into ranges (gaps of up to 3 lines join; a k-gram spans a line or two).
            let mut ranges: Vec<(u32, u32)> = Vec::new();
            for &l in lines.keys() {
                match ranges.last_mut() {
                    Some(r) if l <= r.1 + 3 => r.1 = l + 1,
                    _ => ranges.push((l, l + 1)),
                }
            }
            ranges.truncate(50);
            let score = shared.len() as f64 / up_set.len() as f64;
            matches.push((path.clone(), shared.len(), score, ranges));
        }
    }
    matches.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal).then(a.0.cmp(&b.0)));
    let truncated = matches.len() > MAX_MATCHES;
    matches.truncate(MAX_MATCHES);
    json!({
        "upstreamPrints": up_set.len(),
        "filesCompared": files.len(),
        "truncated": truncated,
        "matches": matches.into_iter().map(|(path, shared, score, lines)| json!({
            "path": path,
            "shared": shared,
            "score": (score * 1000.0).round() / 1000.0,
            "lines": lines.into_iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// Whether a project file is worth comparing (source-like text; not lock files, minified or generated output).
pub fn worth_comparing(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    if name.ends_with(".min.js") || name.ends_with(".map") || name.ends_with(".lock") || name == "package-lock.json" {
        return false;
    }
    if rel.split('/').any(|s| matches!(s, "node_modules" | "target" | "dist" | "build" | ".git" | "vendor" | "HistoryTest")) {
        return false;
    }
    const EXT: &[&str] = &[
        "rs", "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "go", "c", "h", "cc", "cpp", "hpp", "java", "kt", "swift",
        "rb", "php", "cs", "sh", "ps1", "lua", "zig", "scala", "dart", "css", "html", "vue", "svelte", "sql", "toml",
        "yaml", "yml", "md",
    ];
    name.rsplit_once('.').map(|(_, e)| EXT.contains(&e)).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPSTREAM: &str = r#"
/// Levenshtein distance between two strings, two-row dynamic programming.
pub fn levenshtein(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.chars().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == *cb { 0 } else { 1 };
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}
"#;

    #[test]
    fn finds_a_planted_copied_function_even_reindented() {
        // The plan's acceptance test: a copied function planted in a fixture is found.
        let planted = format!(
            "use std::io;\n\nfn main() {{\n    println!(\"hi\");\n}}\n\n// helpers\n{}\n\nfn other() -> u8 {{ 7 }}\n",
            UPSTREAM.replace("    ", "\t")
        );
        let files = vec![
            ("src/own.rs".to_string(), "fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\nfn sub(a: i32, b: i32) -> i32 { a - b }\n".to_string()),
            ("src/util.rs".to_string(), planted),
        ];
        let r = compare(UPSTREAM, &files);
        let m = r["matches"].as_array().unwrap();
        assert_eq!(m.len(), 1, "{r}");
        assert_eq!(m[0]["path"], "src/util.rs");
        assert!(m[0]["score"].as_f64().unwrap() > 0.9, "{r}");
        let first = m[0]["lines"][0].as_array().unwrap();
        // The function starts after line 7 of the planted file.
        assert!(first[0].as_u64().unwrap() >= 7, "{r}");
    }

    #[test]
    fn unrelated_code_and_short_snippets_do_not_match() {
        let files = vec![("a.rs".to_string(), "pub fn levenshtein(a: &str, b: &str) -> usize { 0 }\n".to_string())];
        let r = compare(UPSTREAM, &files);
        assert_eq!(r["matches"].as_array().unwrap().len(), 0, "{r}");
        assert!(fingerprints("short").is_empty());
    }

    #[test]
    fn winnowing_guarantee_holds_for_a_long_enough_shared_run() {
        // Any shared run of K + W - 1 normalised characters must share at least one fingerprint.
        let run: String = (0..(K + W - 1)).map(|i| char::from(b'a' + (i * 7 % 26) as u8)).collect();
        let a = format!("{}{}{}", "x".repeat(100), run, "y".repeat(100));
        let b = format!("{}{}{}", "q".repeat(57), run, "z".repeat(80));
        let fa: HashSet<u64> = fingerprints(&a).into_iter().map(|p| p.hash).collect();
        assert!(fingerprints(&b).iter().any(|p| fa.contains(&p.hash)));
    }

    #[test]
    fn source_urls_are_rewritten_to_raw_and_others_refused() {
        let ok = |s: &str| raw_source_url(s).map(|u| u.to_string());
        assert_eq!(
            ok("https://github.com/o/r/blob/main/src/lib.rs").unwrap(),
            "https://raw.githubusercontent.com/o/r/main/src/lib.rs"
        );
        assert_eq!(
            ok("https://gitlab.com/g/sub/p/-/blob/v1/a/b.py").unwrap(),
            "https://gitlab.com/g/sub/p/-/raw/v1/a/b.py"
        );
        assert_eq!(
            ok("https://codeberg.org/o/r/src/branch/main/x.go").unwrap(),
            "https://codeberg.org/o/r/raw/branch/main/x.go"
        );
        assert!(ok("https://raw.githubusercontent.com/o/r/main/x.rs").is_ok());
        // SECURITY: refusals (CWE-918).
        for bad in [
            "http://raw.githubusercontent.com/o/r/main/x.rs",
            "https://user:pw@raw.githubusercontent.com/o/r/main/x.rs",
            "https://raw.githubusercontent.com:8443/o/r/main/x.rs",
            "https://raw.githubusercontent.com/o/r/main/x.rs?token=1",
            "https://example.com/o/r/blob/main/x.rs",
            "https://169.254.169.254/latest/meta-data",
            "https://github.com/o/r",
            "https://localhost/o/r/blob/main/x",
            "file:///etc/passwd",
        ] {
            assert!(ok(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn robots_rules_follow_rfc_9309() {
        let codeberg = "User-agent: *\nDisallow: /api/\nDisallow: /*/*/raw/\nAllow: /\n";
        assert!(!robots_allows(codeberg, "/o/r/raw/branch/main/x.go"));
        assert!(robots_allows(codeberg, "/o/r/src/branch/main/x.go"));
        assert!(robots_allows("", "/anything"));
        // Our own group wins over `*`.
        let own = "User-agent: *\nDisallow: /\n\nUser-agent: NEXUS-Desktop\nAllow: /pub/\nDisallow: /\n";
        assert!(robots_allows(own, "/pub/x"));
        assert!(!robots_allows(own, "/priv/x"));
        // Longest match wins; Allow wins a tie; `$` anchors.
        let r = "User-agent: *\nDisallow: /a\nAllow: /a/b\nDisallow: /*.php$\n";
        assert!(robots_allows(r, "/a/b/c"));
        assert!(!robots_allows(r, "/a/c"));
        assert!(!robots_allows(r, "/x/y.php"));
        assert!(robots_allows(r, "/x/y.php5"));
        // A pathological pattern stays fast (CWE-1333).
        let evil = format!("User-agent: *\nDisallow: /{}b$\n", "*a".repeat(200));
        assert!(robots_allows(&evil, &format!("/{}", "a".repeat(2000))));
    }

    #[test]
    fn only_source_files_are_compared() {
        assert!(worth_comparing("src/lib.rs"));
        assert!(!worth_comparing("node_modules/x/index.js"));
        assert!(!worth_comparing("dist/app.min.js"));
        assert!(!worth_comparing("Cargo.lock"));
        assert!(!worth_comparing("logo.png"));
    }
}
