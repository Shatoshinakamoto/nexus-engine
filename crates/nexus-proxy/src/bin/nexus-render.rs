// =============================================================================
// Security references in this file: CWE-918, NIST SC-7, NIST AC-6, OWASP LLM06, CWE-359, CWE-200, CWE-94, CWE-400 (cited in the comments below).
//
// File: crates/nexus-proxy/src/bin/nexus-render.rs
// Purpose: `nexus-render` (NTI-11) — the helper that renders ONE web page with JavaScript for site learning
//          ("render JavaScript" option of `nexus-sitelearn`). Site learning runs below the browser broker
//          (CAP-306, crates/nexus-proxy/src/mcp_nx/browser.rs), so it starts this program the same way it starts
//          the document converter: a fixed argv, a cleared environment, one JSON request on stdin, one JSON
//          answer on stdout.
//
//            nexus-render --render-v1 < request.json > answer.json
//
//          Request (one JSON object, at most 64 KiB):
//            {"url": "https://docs.example/guide/", "allow": ["docs.example"], "plain_http": false,
//             "private": [{"host": "docs.test", "addr": "127.0.0.1:8080"}],
//             "chromium": "/abs/path/to/chrome-headless-shell", "no_sandbox": false,
//             "timeout_ms": 30000, "max_chars": 4194304}
//          Answer: {"ok": true, "final_url": "...", "html": "...", "writes_refused": 0, "hosts_refused": 0}
//               or {"ok": false, "code": "render-..."}
// Inputs:  the request (from site learning, which already checked the link against its scope, robots.txt and its
//          own SSRF guard); the page and everything it loads (untrusted).
// Outputs: the rendered HTML (untrusted data for the caller), counts of refused writes and refused hosts.
// Trust boundaries: the web page runs inside headless Chromium (its own sandbox), in a throw-away profile, behind
//          the broker's egress proxy.
// Security controls:
//   - CWE-918 / NIST SC-7: the broker's egress proxy admits only the `allow` hosts and only public addresses (an
//     operator's private exception is bound to one host name and one exact ip:port), for the page, its
//     redirects, scripts, images and data requests alike; DNS is resolved by the proxy, once per connection.
//   - NIST AC-6 / OWASP LLM06: the broker's write gate is on: only GET, HEAD and OPTIONS leave the browser; a
//     page's POST/PUT/DELETE or WebSocket is refused and counted. Downloads are refused. Pop-ups are closed.
//   - CWE-359 / CWE-200: fresh profile and browser context per run; no cookies, no person's profile.
//   - CWE-94: the page is read by compile-time-constant functions in an isolated world (`wait_rendered`,
//     `rendered`), never by text from the page or the request.
//   - CWE-400: request size cap, bounded timeouts (1 to 120 s) with a watchdog that ends the program, page text
//     capped (`max_chars`, at most the broker's 2 Mi characters).
//   - CWE-209 / CWE-532: failures are fixed codes; page text never reaches stderr or a log.
//   - SECURITY-WARNING: `no_sandbox` turns Chromium's sandbox off. It is honoured only when this program runs as
//     root (a throw-away CI container, where Chromium refuses to start otherwise). INSECURE — DEV ONLY.
// Platform: Unix only (the broker's DevTools pipe); elsewhere the answer is `render-unavailable-platform`.
// Dependencies: nexus_proxy::mcp_nx::browser (the CAP-306 broker), serde/serde_json (workspace pins), libc (Unix,
//          existing pin) for the root check.
// =============================================================================

use nexus_proxy::mcp_nx::browser::{
    is_forbidden_ip, BrowserConfig, BrowserSession, EgressPolicy, Resolver, SystemResolver,
    MAX_DOM_CHARS,
};
use nexus_proxy::mcp_nx::McpNxError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The only accepted argument: the protocol version.
const PROTOCOL: &str = "--render-v1";
/// Largest request read from stdin.
const MAX_REQUEST_BYTES: u64 = 64 * 1024;
/// Most allowed hosts, and most private exceptions.
const MAX_HOSTS: usize = 8;
const MAX_PRIVATE: usize = 4;
/// Longest page address accepted.
const MAX_URL_CHARS: usize = 2_048;
/// Quiet period after which a page that builds itself is taken as rendered.
const QUIET: Duration = Duration::from_millis(600);
/// Exit codes: 0 an answer was written (ok or a refusal code), 2 bad argv or request, 3 watchdog.
const EXIT_USAGE: u8 = 2;
const EXIT_WATCHDOG: u8 = 3;

/// One request (see the file header). Unknown fields are refused, so a typo never silently changes behaviour.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RenderRequest {
    url: String,
    allow: Vec<String>,
    #[serde(default)]
    plain_http: bool,
    #[serde(default)]
    private: Vec<PrivateException>,
    chromium: PathBuf,
    #[serde(default)]
    no_sandbox: bool,
    timeout_ms: u64,
    max_chars: usize,
}

/// An operator-approved private address for one host name (the caller's `insecure_allow_private_hosts`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateException {
    host: String,
    addr: SocketAddr,
}

/// Resolves the private exceptions to their one address, everything else through the system resolver. The
/// broker's proxy still refuses any private answer that is not an exact exception (CWE-350).
struct PinnedResolver(BTreeMap<String, IpAddr>);

impl Resolver for PinnedResolver {
    fn resolve(&self, host: &str, port: u16) -> Vec<IpAddr> {
        match self.0.get(host) {
            Some(ip) => vec![*ip],
            None => SystemResolver.resolve(host, port),
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 || args[0] != PROTOCOL {
        eprintln!("nexus-render: usage: nexus-render {PROTOCOL} < request.json");
        return ExitCode::from(EXIT_USAGE);
    }
    let mut raw = Vec::new();
    // SECURITY: capped read (CWE-400); one byte over the cap refuses the request.
    if std::io::stdin()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut raw)
        .is_err()
        || raw.len() as u64 > MAX_REQUEST_BYTES
    {
        eprintln!("nexus-render: the request is missing or too large");
        return ExitCode::from(EXIT_USAGE);
    }
    let req: RenderRequest = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("nexus-render: the request is not valid");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let answer = match check(&req) {
        Err(code) => refusal(code),
        Ok(()) => {
            // SECURITY: the watchdog ends the program if the browser hangs past the whole budget (CWE-400). The
            // browser runs in its own process group with the DevTools pipe to this program; when this program
            // ends, the pipe closes and the browser shuts down.
            let budget = Duration::from_millis(req.timeout_ms);
            std::thread::spawn(move || {
                std::thread::sleep(budget + Duration::from_secs(5));
                let _ = writeln!(std::io::stdout(), "{}", refusal("render-timeout"));
                std::process::exit(i32::from(EXIT_WATCHDOG));
            });
            render(&req, budget)
        }
    };
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{answer}").and_then(|_| out.flush()).is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// A refusal answer with a fixed code.
fn refusal(code: &str) -> Value {
    json!({ "ok": false, "code": code })
}

/// Checks a request before anything starts.
///
/// # Security
/// Allow-list validation (CWE-20): http(s) address without user info or control characters; host names as the
/// broker accepts them (no IP literals); private exceptions only for listed hosts; an absolute browser path;
/// bounded numbers; and `no_sandbox` only as root (INSECURE — DEV ONLY).
fn check(req: &RenderRequest) -> Result<(), &'static str> {
    if cfg!(not(unix)) {
        return Err("render-unavailable-platform");
    }
    if req.url.chars().count() > MAX_URL_CHARS || req.url.chars().any(char::is_control) {
        return Err("render-bad-request");
    }
    let scheme_ok =
        req.url.starts_with("https://") || (req.plain_http && req.url.starts_with("http://"));
    if !scheme_ok {
        return Err("render-bad-request");
    }
    if req.allow.is_empty()
        || req.allow.len() > MAX_HOSTS
        || !req.allow.iter().all(|h| valid_host(h))
    {
        return Err("render-bad-request");
    }
    if req.private.len() > MAX_PRIVATE || !req.private.iter().all(|p| req.allow.contains(&p.host)) {
        return Err("render-bad-request");
    }
    if !(1_000..=120_000).contains(&req.timeout_ms)
        || req.max_chars == 0
        || req.max_chars > MAX_DOM_CHARS
    {
        return Err("render-bad-request");
    }
    if !req.chromium.is_absolute() || !req.chromium.is_file() {
        return Err("render-no-browser");
    }
    if req.no_sandbox && !running_as_root() {
        // SECURITY: the sandbox may be switched off only where Chromium cannot run with it (root containers).
        return Err("render-no-sandbox-refused");
    }
    Ok(())
}

/// A lower-case DNS name or `*.suffix`, no IP literal, no port (the broker's allow-list format).
fn valid_host(h: &str) -> bool {
    let name = h.strip_prefix("*.").unwrap_or(h);
    !name.is_empty()
        && name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[cfg(unix)]
fn running_as_root() -> bool {
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn running_as_root() -> bool {
    false
}

/// Maps a broker error to a fixed code (CWE-209: no page or system text leaves this program).
fn code_of(e: &McpNxError) -> &'static str {
    match e {
        McpNxError::Limit(_) => "render-timeout",
        McpNxError::Refused(_) => "render-refused",
        _ => "render-failed",
    }
}

/// Renders the page: launch, write gate on, downloads refused, open, wait until it stops changing, read.
fn render(req: &RenderRequest, budget: Duration) -> Value {
    let started = Instant::now();
    if req.no_sandbox {
        // SECURITY-WARNING: INSECURE — DEV ONLY (root CI container). Said on stderr so it is never silent.
        eprintln!("nexus-render: WARNING: Chromium sandbox is OFF (root container only)");
    }
    let policy = EgressPolicy {
        allow_domains: req.allow.clone(),
        allow_plain_http: req.plain_http,
        private_exceptions: req
            .private
            .iter()
            .map(|p| (p.host.clone(), p.addr))
            .collect(),
    };
    // Only exact exceptions are pinned; an exception that is actually a public address needs no pin.
    let pins: BTreeMap<String, IpAddr> = req
        .private
        .iter()
        .filter(|p| is_forbidden_ip(p.addr.ip()))
        .map(|p| (p.host.clone(), p.addr.ip()))
        .collect();
    let cfg = BrowserConfig {
        chromium: req.chromium.clone(),
        no_sandbox: req.no_sandbox,
        // One command never waits longer than the whole budget.
        timeout: budget.min(Duration::from_secs(30)),
    };
    let mut session = match BrowserSession::launch(cfg, policy, Arc::new(PinnedResolver(pins))) {
        Ok(s) => s,
        Err(_) => return refusal("render-no-browser"),
    };
    let result = (|| -> Result<Value, McpNxError> {
        // SECURITY: writes refused, downloads refused (NIST AC-6).
        session.enable_write_gate()?;
        session.set_downloads(None)?;
        session.navigate(&req.url)?;
        let left = budget.saturating_sub(started.elapsed());
        session.wait_rendered(QUIET, left.min(Duration::from_secs(20)))?;
        let _ = session.close_stray_tabs();
        let (final_url, html) = session.rendered(req.max_chars)?;
        let (refused_writes, _, _) = session.take_write_log();
        // A WebSocket stopped by the write gate is a refused write (counted above), not a refused host.
        let hosts_refused = session
            .decisions()
            .iter()
            .filter(|d| !d.allowed && d.reason != "websocket_gate")
            .count();
        Ok(json!({
            "ok": true,
            "final_url": final_url.chars().take(MAX_URL_CHARS * 2).collect::<String>(),
            "html": html,
            "writes_refused": refused_writes.len(),
            "hosts_refused": hosts_refused,
        }))
    })();
    session.close();
    result.unwrap_or_else(|e| refusal(code_of(&e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(v: Value) -> Result<RenderRequest, serde_json::Error> {
        serde_json::from_value(v)
    }

    fn base() -> Value {
        json!({"url": "https://docs.example/guide/", "allow": ["docs.example"], "chromium": "/bin/sh",
               "timeout_ms": 5000, "max_chars": 1000})
    }

    #[test]
    fn requests_are_checked_before_anything_starts() {
        // Outside Unix there is no browser broker: even a good request is refused, with that one code.
        if cfg!(not(unix)) {
            assert_eq!(
                check(&req(base()).unwrap()),
                Err("render-unavailable-platform")
            );
            return;
        }
        assert!(check(&req(base()).unwrap()).is_ok());
        let with = |k: &str, v: Value| {
            let mut b = base();
            b[k] = v;
            check(&req(b).unwrap())
        };
        assert_eq!(
            with("url", json!("ftp://docs.example/")),
            Err("render-bad-request")
        );
        assert_eq!(
            with("url", json!("http://docs.example/")),
            Err("render-bad-request"),
            "plain http needs the flag"
        );
        assert_eq!(
            with("url", json!("https://docs.example/\nx")),
            Err("render-bad-request")
        );
        assert_eq!(with("allow", json!([])), Err("render-bad-request"));
        assert_eq!(
            with("allow", json!(["10.0.0.1"])),
            Err("render-bad-request"),
            "no IP literals"
        );
        assert_eq!(
            with("allow", json!(["Docs.Example"])),
            Err("render-bad-request"),
            "lower case only"
        );
        assert_eq!(
            with(
                "private",
                json!([{"host": "other.test", "addr": "127.0.0.1:80"}])
            ),
            Err("render-bad-request")
        );
        assert_eq!(with("timeout_ms", json!(999)), Err("render-bad-request"));
        assert_eq!(
            with("max_chars", json!(MAX_DOM_CHARS + 1)),
            Err("render-bad-request")
        );
        assert_eq!(
            with("chromium", json!("relative/chrome")),
            Err("render-no-browser")
        );
        assert!(
            req(
                json!({"url": "https://a.example/", "allow": ["a.example"], "chromium": "/bin/sh",
                            "timeout_ms": 5000, "max_chars": 10, "extra": 1})
            )
            .is_err(),
            "unknown fields are refused"
        );
        if !running_as_root() {
            assert_eq!(
                with("no_sandbox", json!(true)),
                Err("render-no-sandbox-refused")
            );
        }
    }
}
