//! File: claude-rust/core/src/links.rs
//!
//! Purpose: the one list of web hosts NEXUS Desktop may open in the person's browser, and the check every
//! `app.openExternal` request goes through. Port of claude-ui `src/shared/links.ts`; `tests/parity.rs` compares
//! the list and the decisions with the TypeScript version.
//! Inputs: a URL string from the window (untrusted: it may come from a model reply or a help page).
//! Outputs: true/false.
//! Security:
//!  - https only, exact host match (no subdomain wildcard), no user info, no explicit port, at most 2,048 UTF-16
//!    units, so a model reply cannot send the person to a look-alike or credential-phishing URL (CWE-601 open
//!    redirect, ASVS V5.1.5, plan section 4.6).
//!  - Parsing uses the WHATWG URL parser (`url` crate, the same rules as the TypeScript `URL` class), not a
//!    regular expression, so `https://github.com@evil.example` or `https://github.com.evil.example` are judged on
//!    the real host. Control characters and spaces are refused before parsing, because the parser would silently
//!    strip some of them and hide what the person is about to open (CWE-116).
//!
//! Dependencies: url.

use url::Url;

use crate::js::utf16_len;

/// Hosts the shell will open. Each entry, why it is here and when it was added (the same list and reasons as
/// links.ts; docs/files/claude-desktop-allowlists.md):
///  - github.com: project source, releases, the validation report and issue reporting (2026-11-23, plan §5.7).
///  - ollama.com: Ollama download page and model library (2026-11-23, Home and Models views).
///  - huggingface.co: model pages shown in catalog search results (2026-11-23, Models view).
///  - nodejs.org: Node.js download, needed by this variant to run the MCP gateway (2026-11-23, plan §4.9).
///  - The 2026-12-07 quality-hub references (owner chose "Add the reference sites" on 2026-12-07, plan QAH-11): security,
///    language and performance guides that Develop › Quality links to (audit_kit.rs REFS). Exact hosts only:
///    owasp.org, cheatsheetseries.owasp.org, genai.owasp.org, cwe.mitre.org, csrc.nist.gov, nvd.nist.gov, www.cisa.gov, osv.dev, www.first.org, slsa.dev, rustsec.org, anssi-fr.github.io, doc.rust-lang.org, docs.rs, nnethercote.github.io, bheisler.github.io, go.dev, pkg.go.dev, docs.python.org, bandit.readthedocs.io, guides.rubyonrails.org, wiki.sei.cmu.edu, best.openssf.org, learn.microsoft.com, docs.oracle.com, support.apple.com, www.cisecurity.org, docs.github.com, www.shellcheck.net, www.brendangregg.com, perfwiki.github.io, sre.google, web.dev.
pub const EXTERNAL_HOSTS: [&str; 39] = [
    "github.com",
    "ollama.com",
    "huggingface.co",
    "nodejs.org",
    "owasp.org",
    "cheatsheetseries.owasp.org",
    "genai.owasp.org",
    "cwe.mitre.org",
    "csrc.nist.gov",
    "nvd.nist.gov",
    "www.cisa.gov",
    "osv.dev",
    "www.first.org",
    "slsa.dev",
    "rustsec.org",
    "anssi-fr.github.io",
    "doc.rust-lang.org",
    "docs.rs",
    "nnethercote.github.io",
    "bheisler.github.io",
    "go.dev",
    "pkg.go.dev",
    "docs.python.org",
    "bandit.readthedocs.io",
    "guides.rubyonrails.org",
    "wiki.sei.cmu.edu",
    "best.openssf.org",
    "learn.microsoft.com",
    "docs.oracle.com",
    "support.apple.com",
    "www.cisecurity.org",
    "docs.github.com",
    "www.shellcheck.net",
    "www.brendangregg.com",
    "perfwiki.github.io",
    "sre.google",
    "web.dev",
    // NTI-130 (2026-12-14): Discover "Search on NGC" link-out; NEXUS lists and downloads nothing from NGC.
    "catalog.ngc.nvidia.com",
    // NTI-123: Discover "Open on Kaggle" link-out.
    "www.kaggle.com",
];

/// Longest URL accepted for opening in the browser.
pub const MAX_EXTERNAL_URL: usize = 2048;

/// True when `raw` may be opened in the system browser.
pub fn is_allowed_external(raw: &str) -> bool {
    let len = utf16_len(raw);
    if len == 0 || len > MAX_EXTERNAL_URL {
        return false;
    }
    // SECURITY: control characters (U+0000-U+0020) and DEL are refused before parsing (CWE-116).
    if raw.chars().any(|c| c <= ' ' || c == '\u{7f}') {
        return false;
    }
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    // SECURITY: https only, no embedded credentials, default port only, exact host match (CWE-601).
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
    {
        return false;
    }
    match url.host_str() {
        Some(host) => EXTERNAL_HOSTS.contains(&host.to_ascii_lowercase().as_str()),
        None => false,
    }
}

const REPO: &str = "https://github.com/Shatoshinakamoto/nexus-engine";

/// Links the app itself uses (all pass [`is_allowed_external`], checked by a test).
pub fn links() -> [(&'static str, String); 7] {
    [
        ("repo", REPO.to_string()),
        ("issues", format!("{REPO}/issues")),
        ("releases", format!("{REPO}/releases")),
        (
            "runtimeValidation",
            format!("{REPO}/blob/main/docs/reports/20261121-050658-validation-followup.md"),
        ),
        ("ollamaDownload", "https://ollama.com/download".to_string()),
        ("ollamaSearch", "https://ollama.com/search".to_string()),
        ("nodeDownload", "https://nodejs.org/en/download".to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_only_exact_https_hosts() {
        assert!(is_allowed_external("https://github.com/x"));
        assert!(is_allowed_external("https://GitHub.com/x"));
        assert!(!is_allowed_external("http://github.com/x"));
        assert!(!is_allowed_external("https://github.com@evil.example/"));
        assert!(!is_allowed_external("https://github.com.evil.example/"));
        assert!(!is_allowed_external("https://github.com:444/"));
        assert!(!is_allowed_external("https://a:b@github.com/"));
        assert!(!is_allowed_external("https://github.com/\tx"));
        assert!(!is_allowed_external("https://api.github.com/"));
        for (_, link) in links() {
            assert!(is_allowed_external(&link), "{link}");
        }
    }
}
