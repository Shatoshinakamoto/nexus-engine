//! File: crates/nexus-sitelearn/src/scope.rs
//!
//! Purpose: the URL half of the SSRF guard and the crawl scope.
//! - [`check_url`]: scheme, credentials, port, host allow/deny lists, built-in internal-name deny
//!   list. Runs on the seed link, every discovered link and every redirect hop.
//! - [`SiteScope`]: what one learned site covers (same host, under the seed's path prefix) and
//!   which paths are never worth fetching (binary files; GitHub commit/blame/archive pages...).
//! - [`default_category`]: `web/<host>/<first path segment>` for the catdb tree.
//!
//! Inputs: untrusted links (from the user and from fetched pages).
//! Outputs: a parsed, normalised `url::Url`, or a fixed error code.
//!
//! Security controls:
//! - CWE-918: only http/https; allowed ports only; internal names (`localhost`, `*.local`,
//!   `*.internal`, `metadata.google.internal`, ...) refused before any DNS lookup; the address
//!   check happens in `net`.
//! - CWE-522: links with a user name or password are refused, so credentials are never stored.
//! - CWE-20: the WHATWG parser (`url` crate) canonicalises hosts (IDNA, IP literals in odd
//!   notations such as `http://2130706433/` become `127.0.0.1`), so tricks cannot bypass the lists.
//! - CWE-400: link length capped; paths that explode into endless pages are excluded.
//!
//! Dependencies: url (WHATWG URL parser), nexus-catdb (`normalize_url` shared cache key), nexus-nxdb (its check for links
//! that let their holder in).

use url::{Host, Url};

use crate::config::SiteLearnConfig;
use crate::SiteLearnError;

/// Longest link accepted.
pub const MAX_URL_LEN: usize = 2048;

/// Host names (and suffixes, when starting with `.`) that are never fetched.
const BUILTIN_DENY: &[&str] = &[
    "localhost",
    ".localhost",
    ".local",
    ".internal",
    ".intranet",
    ".lan",
    ".home.arpa",
    ".corp",
    "metadata",
    "metadata.google.internal",
    "instance-data",
    ".in-addr.arpa",
    ".ip6.arpa",
];

/// File extensions that are not readable pages.
const BINARY_EXT: &[&str] = &[
    "7z",
    "apk",
    "avi",
    "bin",
    "bmp",
    "bz2",
    "class",
    "deb",
    "dll",
    "dmg",
    "doc",
    "docx",
    "eot",
    "exe",
    "flac",
    "gguf",
    "gif",
    "gz",
    "ico",
    "iso",
    "jar",
    "jpeg",
    "jpg",
    "m4a",
    "mkv",
    "mov",
    "mp3",
    "mp4",
    "msi",
    "nexus",
    "nxm",
    "ogg",
    "otf",
    "pdf",
    "png",
    "ppt",
    "pptx",
    "rar",
    "rpm",
    "safetensors",
    "so",
    "svg",
    "tar",
    "tgz",
    "ttf",
    "wasm",
    "wav",
    "webm",
    "webp",
    "woff",
    "woff2",
    "xls",
    "xlsx",
    "xz",
    "zip",
    "zst",
];

/// GitHub repository sub-paths that are huge, generated or not documentation.
const GITHUB_SKIP: &[&str] = &[
    "commit",
    "commits",
    "blame",
    "compare",
    "archive",
    "releases/download",
    "raw",
    "stargazers",
    "watchers",
    "network",
    "graphs",
    "pulse",
    "forks",
    "actions",
    "security",
    "settings",
    "search",
    "issues",
    "pull",
    "pulls",
    "discussions",
    "activity",
    "deployments",
    "attestations",
    "branches",
    "tags",
    "packages",
    "labels",
    "milestones",
    "projects",
    "contributors",
];

/// `true` for the parts of a GitHub repository worth learning, given the path after `/<owner>/<repo>`
/// (no leading slash): the front page (`""`), `tree/<branch>[/...]`, `blob/<branch>/<file>` and the wiki.
/// Everything else (issues, pull requests, insights, community, settings, new tabs GitHub adds later) is refused.
pub fn github_content_path(rest: &str) -> bool {
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || rest == "wiki" || rest.starts_with("wiki/") {
        return true;
    }
    let mut it = rest.splitn(3, '/');
    match (it.next(), it.next(), it.next()) {
        // `tree/<branch>` is a branch's root folder; deeper paths are folders.
        (Some("tree"), Some(b), _) => !b.is_empty(),
        // `blob/<branch>/<file>` needs a file part.
        (Some("blob"), Some(b), Some(f)) => !b.is_empty() && !f.is_empty(),
        _ => false,
    }
}

/// Checks one link against the scheme, credential, port and host rules.
///
/// * `raw`: the link (untrusted).
/// * Returns the parsed URL with the fragment removed.
/// * Errors: `bad_url`, `url_credentials`, `scheme_not_allowed`, `port_not_allowed`,
///   `host_denied`, `host_not_allowed`.
///
/// Security: see the file header (CWE-918, CWE-522, CWE-20). This does not resolve DNS; the
/// caller must still pass the host through `net::resolve_checked`.
pub fn check_url(raw: &str, cfg: &SiteLearnConfig) -> Result<Url, SiteLearnError> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_URL_LEN || raw.chars().any(|c| c.is_control()) {
        return Err(SiteLearnError("bad_url"));
    }
    let mut u = Url::parse(raw).map_err(|_| SiteLearnError("bad_url"))?;
    match u.scheme() {
        "https" => {}
        "http" if !cfg.https_only => {}
        _ => return Err(SiteLearnError("scheme_not_allowed")),
    }
    // SECURITY: credentials in links are refused, never stored or sent (CWE-522).
    if !u.username().is_empty() || u.password().is_some() {
        return Err(SiteLearnError("url_credentials"));
    }
    let port = u.port_or_known_default().ok_or(SiteLearnError("bad_url"))?;
    if !cfg.ports().contains(&port) {
        return Err(SiteLearnError("port_not_allowed"));
    }
    let host = host_string(&u)?;
    if host_matches_any(&host, BUILTIN_DENY) || host_matches_any(&host, &cfg.deny_hosts) {
        // An exact private-host exception (INSECURE — DEV ONLY) also lifts the built-in name
        // deny list for that one name, so tests and the owner's own intranet can be reached.
        let excepted = cfg
            .insecure_allow_private_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host));
        if !excepted || host_matches_any(&host, &cfg.deny_hosts) {
            return Err(SiteLearnError("host_denied"));
        }
    }
    if !cfg.allow_hosts.is_empty() && !host_matches_any(&host, &cfg.allow_hosts) {
        return Err(SiteLearnError("host_not_allowed"));
    }
    // A bare name without a dot (e.g. `http://router/`) is an internal name on most networks.
    if matches!(u.host(), Some(Host::Domain(_)))
        && !host.contains('.')
        && !cfg
            .insecure_allow_private_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host))
    {
        return Err(SiteLearnError("host_denied"));
    }
    u.set_fragment(None);
    Ok(u)
}

/// What stands in a stored link for the part that was left out because it lets its holder in.
pub const REMOVED: &str = "?[removed]";

/// Whether a link lets its holder in: it carries a user name with a password, a token, a key, a session or a signature.
/// Also true for the stored form of such a link ([`without_secret`]), which leads nowhere.
///
/// Security: CWE-522 / CWE-598. The check is the one of the stores themselves (`nexus_nxdb::store::link_secret`), so a
/// link that a store refuses is never fetched first. Best effort: a secret in the path is not seen.
pub fn link_is_secret(link: &str) -> bool {
    link.ends_with(REMOVED) || nexus_nxdb::store::link_secret(link).is_some()
}

/// The form in which a link is written down (queue, audit row, final address of a page): an ordinary link as it is, and
/// a link that lets its holder in without its parameters, with [`REMOVED`] in their place.
///
/// All links of one page that differ only in their secret get one form, so a site that gives out a new token with
/// every answer adds one row to the queue and not one per visit (CWE-770).
///
/// Security: nothing derived from the secret is kept, not even a digest that could be tried out (CWE-532, CWE-312).
pub fn without_secret(link: &str) -> String {
    if !link_is_secret(link) {
        return link.to_string();
    }
    let page = link.split(['?', '&', ';', '#']).next().unwrap_or("");
    if nexus_nxdb::store::link_secret(page).is_none() {
        return format!("{page}{REMOVED}");
    }
    // A user name and password in the path (a link inside a link): only the host is left.
    let host_end = page
        .find("://")
        .and_then(|a| page[a + 3..].find('/').map(|b| a + 3 + b + 1));
    match host_end.map(|e| &page[..e]) {
        Some(host) if nexus_nxdb::store::link_secret(host).is_none() => format!("{host}{REMOVED}"),
        _ => REMOVED.to_string(),
    }
}

/// The URL's host as a lowercase string (IPv6 in brackets).
pub fn host_string(u: &Url) -> Result<String, SiteLearnError> {
    match u.host() {
        Some(Host::Domain(d)) => Ok(d.trim_end_matches('.').to_ascii_lowercase()),
        Some(Host::Ipv4(v4)) => Ok(v4.to_string()),
        Some(Host::Ipv6(v6)) => Ok(format!("[{v6}]")),
        None => Err(SiteLearnError("bad_url")),
    }
}

/// `true` when `host` matches an entry: exact name, or `.suffix` (the domain and its subdomains).
pub fn host_matches_any<S: AsRef<str>>(host: &str, list: &[S]) -> bool {
    list.iter().any(|p| {
        let p = p.as_ref().to_ascii_lowercase();
        match p.strip_prefix('.') {
            Some(dom) => host == dom || host.ends_with(&p),
            None => host == p,
        }
    })
}

/// Syntax check for a config host pattern: `name.example`, `.example`, or an IP literal.
pub fn valid_host_pattern(p: &str) -> bool {
    let body = p.strip_prefix('.').unwrap_or(p);
    !body.is_empty()
        && p.len() <= 253
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

/// What one learned site covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteScope {
    /// `https` or `http`.
    pub scheme: String,
    /// Lowercase host.
    pub host: String,
    /// Port (default port included).
    pub port: u16,
    /// Path prefix every page must be under (`/` = whole host).
    pub prefix: String,
    /// GitHub repository rules on (`github.com/<owner>/<repo>`).
    pub github_repo: bool,
}

impl SiteScope {
    /// Builds the scope from a checked seed link.
    ///
    /// * `whole_host`: true = everything on the host; false = only under the seed's folder.
    ///
    /// GitHub: a link to `github.com/<owner>/<repo>/...` is scoped to that repository.
    pub fn from_seed(seed: &Url, whole_host: bool) -> Result<Self, SiteLearnError> {
        let host = host_string(seed)?;
        let port = seed
            .port_or_known_default()
            .ok_or(SiteLearnError("bad_url"))?;
        let segs: Vec<&str> = seed
            .path_segments()
            .map(|s| s.filter(|x| !x.is_empty()).collect())
            .unwrap_or_default();
        let github_repo = host == "github.com" && segs.len() >= 2;
        let prefix = if whole_host {
            "/".to_string()
        } else if github_repo {
            format!("/{}/{}", segs[0], segs[1])
        } else {
            let path = seed.path();
            if path.ends_with('/') {
                path.trim_end_matches('/').to_string()
            } else {
                // A file-like last segment (`index.html`) means its folder is the scope.
                match segs.last() {
                    Some(last) if last.contains('.') => {
                        let cut = path.rfind('/').unwrap_or(0);
                        path[..cut].to_string()
                    }
                    _ => path.to_string(),
                }
            }
        };
        let prefix = if prefix.is_empty() {
            "/".to_string()
        } else {
            prefix
        };
        Ok(Self {
            scheme: seed.scheme().to_string(),
            host,
            port,
            prefix,
            github_repo,
        })
    }

    /// Stable key of the site in the ledger: `scheme://host:port/prefix`.
    pub fn key(&self) -> String {
        format!(
            "{}://{}:{}{}",
            self.scheme, self.host, self.port, self.prefix
        )
    }

    /// `true` when `u` is inside this site and worth fetching (documents not included).
    pub fn contains(&self, u: &Url) -> bool {
        self.contains_with(u, false)
    }

    /// Same as [`Self::contains`]; with `documents` true, links to office files, PDFs and e-books are worth
    /// fetching too (NTI-71: the learner has a converter and `learn_documents` is on).
    pub fn contains_with(&self, u: &Url, documents: bool) -> bool {
        let Ok(host) = host_string(u) else {
            return false;
        };
        if host != self.host
            || u.scheme() != self.scheme
            || u.port_or_known_default() != Some(self.port)
        {
            return false;
        }
        let path = u.path();
        let under = self.prefix == "/"
            || path == self.prefix
            || (path.starts_with(&self.prefix)
                && path.as_bytes().get(self.prefix.len()) == Some(&b'/'));
        if !under {
            return false;
        }
        if let Some(ext) = path
            .rsplit('/')
            .next()
            .and_then(|last| last.rsplit_once('.'))
            .map(|(_, e)| e)
        {
            let ext = ext.to_ascii_lowercase();
            // NTI-71: document formats are allowed only when the learner can convert them.
            if BINARY_EXT.contains(&ext.as_str())
                && !(documents && nexus_catdb::docs::canonical_label(&ext).is_some())
            {
                return false;
            }
        }
        if self.github_repo {
            // Query strings on GitHub are views of the same page (tabs, plain=1, sort orders).
            if u.query().is_some() {
                return false;
            }
            let rest = path[self.prefix.len()..].trim_start_matches('/');
            // SECURITY / quality (PC run SL-PC-2, 2026-12-12): an allow-list, not only the skip list. A deny list
            // kept missing new repository tabs (`community`, `custom-properties`, `insights`, ...) that use the
            // page budget and teach nothing; only the repository front page, files and folders (`tree/`,
            // `blob/`) and the wiki are documentation (CWE-183: prefer allow-lists to deny-lists).
            if !github_content_path(rest) {
                return false;
            }
            if GITHUB_SKIP.iter().any(|s| {
                rest == *s || (rest.starts_with(s) && rest.as_bytes().get(s.len()) == Some(&b'/'))
            }) {
                return false;
            }
        }
        true
    }
}

/// Default catdb category for a page: `web/<host-slug>` plus the first path segment under the
/// site's prefix (GitHub: `web/github-com/<owner>-<repo>`).
///
/// Security: the result is built only from `[a-z0-9-]` (catdb's allow-list, CWE-20).
pub fn default_category(scope: &SiteScope) -> String {
    let host = slug(&scope.host);
    let tail = slug(&scope.prefix.trim_matches('/').replace('/', "-"));
    if tail.is_empty() {
        format!("web/{host}")
    } else {
        format!("web/{host}/{tail}")
    }
}

/// Lowercase `[a-z0-9-]` slug, at most 48 characters (a catdb segment).
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    out.trim_end_matches('-').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> SiteLearnConfig {
        SiteLearnConfig::default()
    }

    #[test]
    fn a_link_that_lets_its_holder_in_is_written_down_without_its_secret() {
        let t = format!("{}7", "t".repeat(31));
        for (link, shown) in [
            (
                format!("https://a.example/v?access_token={t}"),
                "https://a.example/v?[removed]",
            ),
            (
                format!("https://a.example/v?page=2&sig={t}"),
                "https://a.example/v?[removed]",
            ),
            (
                format!("https://a.example/v;jsessionid={t}?page=2"),
                "https://a.example/v?[removed]",
            ),
            (
                format!("https://a.example/v#token={t}"),
                "https://a.example/v?[removed]",
            ),
            // A link inside a link: the first one is already the end of what may stay.
            (
                format!("https://a.example/go/https://u:{t}@b.example/x"),
                "https://a.example/?[removed]",
            ),
            (format!("https://u:{t}@b.example/x"), "?[removed]"),
        ] {
            assert!(link_is_secret(&link), "{link}");
            let got = without_secret(&link);
            assert_eq!(got, shown);
            // The written form says the same thing again and does not change any more.
            assert!(link_is_secret(&got));
            assert_eq!(without_secret(&got), got);
        }
        for plain in [
            "https://a.example/v?page=2",
            "https://a.example/token/",
            "https://a.example/\u{e9}?q=\u{fc}",
            "",
        ] {
            assert!(!link_is_secret(plain), "{plain}");
            assert_eq!(without_secret(plain), plain);
        }
    }

    #[test]
    fn hostile_links_are_refused() {
        let c = cfg();
        for (bad, code) in [
            ("file:///etc/passwd", "scheme_not_allowed"),
            ("gopher://x.org/", "scheme_not_allowed"),
            ("http://example.org/", "scheme_not_allowed"),
            ("https://user:pw@example.org/", "url_credentials"),
            ("https://example.org:8443/", "port_not_allowed"),
            ("https://localhost/", "host_denied"),
            ("https://LOCALHOST./", "host_denied"),
            (
                "https://metadata.google.internal/computeMetadata/v1/",
                "host_denied",
            ),
            ("https://printer.local/", "host_denied"),
            ("https://router/", "host_denied"),
            ("not a url", "bad_url"),
        ] {
            assert_eq!(check_url(bad, &c).unwrap_err().0, code, "{bad}");
        }
        // Odd IP notations are canonicalised (then refused later by the address check).
        let u = check_url("https://2130706433/", &c).unwrap();
        assert_eq!(host_string(&u).unwrap(), "127.0.0.1");
    }

    #[test]
    fn allow_and_deny_lists() {
        let mut c = cfg();
        c.allow_hosts = vec![".github.com".into()];
        assert!(check_url("https://docs.github.com/x", &c).is_ok());
        assert!(check_url("https://github.com/x", &c).is_ok());
        assert_eq!(
            check_url("https://evilgithub.com/", &c).unwrap_err().0,
            "host_not_allowed"
        );
        c.deny_hosts = vec!["docs.github.com".into()];
        assert_eq!(
            check_url("https://docs.github.com/x", &c).unwrap_err().0,
            "host_denied"
        );
    }

    #[test]
    fn github_repo_scope() {
        let seed = check_url("https://github.com/Owner/Repo/tree/main/docs", &cfg()).unwrap();
        let s = SiteScope::from_seed(&seed, false).unwrap();
        assert!(s.github_repo);
        assert_eq!(s.prefix, "/Owner/Repo");
        let ok = |l: &str| s.contains(&Url::parse(l).unwrap());
        assert!(ok("https://github.com/Owner/Repo"));
        assert!(ok("https://github.com/Owner/Repo/blob/main/README.md"));
        assert!(!ok("https://github.com/Owner/Repo/commits/main"));
        assert!(!ok("https://github.com/Owner/Repo/archive/main.zip"));
        assert!(!ok("https://github.com/Owner/Repo/blob/main/a.png"));
        assert!(!ok("https://github.com/Owner/Repo?tab=readme"));
        assert!(!ok("https://github.com/Owner/RepoX"));
        // PC run SL-PC-2 (2026-12-12): repository tabs outside the allow-list are not fetched.
        for tab in [
            "community",
            "custom-properties",
            "insights",
            "pulse",
            "issues/1",
            "pulls",
            "graphs/contributors",
            "security/policy",
            "settings",
            "releases",
            "tags",
            "branches",
            "actions",
            "new-tab-github-adds",
        ] {
            assert!(
                !ok(&format!("https://github.com/Owner/Repo/{tab}")),
                "{tab}"
            );
        }
        assert!(ok("https://github.com/Owner/Repo/tree/main"));
        assert!(ok("https://github.com/Owner/Repo/tree/main/src/x"));
        assert!(ok("https://github.com/Owner/Repo/wiki/Home"));
        assert!(!ok("https://github.com/Owner/Repo/blob/main"));
        assert!(!ok("https://github.com/Other/Repo"));
        assert_eq!(default_category(&s), "web/github-com/owner-repo");
    }

    #[test]
    fn folder_scope() {
        let seed = check_url("https://docs.example.org/guide/index.html", &cfg()).unwrap();
        let s = SiteScope::from_seed(&seed, false).unwrap();
        assert_eq!(s.prefix, "/guide");
        assert!(s.contains(&Url::parse("https://docs.example.org/guide/a.html").unwrap()));
        assert!(!s.contains(&Url::parse("https://docs.example.org/blog/").unwrap()));
        assert!(!s.contains(&Url::parse("https://other.example.org/guide/").unwrap()));
        let whole = SiteScope::from_seed(&seed, true).unwrap();
        assert!(whole.contains(&Url::parse("https://docs.example.org/blog/").unwrap()));
        assert_eq!(default_category(&whole), "web/docs-example-org");
    }

    #[test]
    fn documents_are_in_scope_only_when_the_learner_can_convert_them() {
        let seed = check_url("https://docs.example.org/guide/index.html", &cfg()).unwrap();
        let s = SiteScope::from_seed(&seed, false).unwrap();
        let u = |l: &str| Url::parse(l).unwrap();
        for d in [
            "manual.pdf",
            "Report.DOCX",
            "slides.pptx",
            "sheet.xlsx",
            "old.doc",
        ] {
            let link = u(&format!("https://docs.example.org/guide/{d}"));
            assert!(!s.contains(&link), "{d} without a converter");
            assert!(s.contains_with(&link, true), "{d} with a converter");
        }
        // Binaries, archives and media stay out even with a converter (CWE-183 allow-list).
        for b in ["setup.exe", "src.zip", "logo.png", "talk.mp4", "model.gguf"] {
            assert!(
                !s.contains_with(&u(&format!("https://docs.example.org/guide/{b}")), true),
                "{b}"
            );
        }
        // Scope rules still apply to documents.
        assert!(!s.contains_with(&u("https://docs.example.org/blog/a.pdf"), true));
        assert!(!s.contains_with(&u("https://evil.example.com/guide/a.pdf"), true));
    }
}
