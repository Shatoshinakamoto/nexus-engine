// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/browser.rs
// Purpose: CAP-306 browser DOM action broker with ephemeral profile isolation.
//          Browser tools never touch the person's own browser profile. Each
//          `BrowserSession`:
//            1. creates a fresh, private (0700) temporary profile directory;
//            2. starts its own `EgressProxy` on 127.0.0.1 that enforces the domain
//               allow-list, resolves DNS ITSELF and refuses private, loopback,
//               link-local, CGNAT, multicast and other non-public addresses
//               (SSRF and DNS-rebinding defence: the IP that was checked is the IP
//               that is connected to);
//            3. launches headless Chromium with that profile, all traffic forced
//               through the proxy (`--proxy-bypass-list=<-loopback>` removes the
//               implicit localhost bypass), extensions/sync/background networking
//               off, and DevTools over a private pipe (fd 3/4), never a TCP port that
//               other local processes could attach to;
//            4. opens a new browser context (zero cookies, zero storage) and drives
//               it with CDP: navigate, read text, click, type, DOM snapshot,
//               screenshot, list cookies;
//            5. on close/drop: disposes the context, kills the browser process group
//               and deletes the profile directory.
// Inputs:  model-chosen URLs and CSS selectors (untrusted); operator policy.
// Outputs: page text/DOM/screenshot strings, audit decisions.
// Security controls:
//   - CWE-918 (SSRF) / OWASP API7: allow-list + public-IP check on every connection,
//     done by the proxy, so redirects, subresources and scripts are covered too.
//   - CWE-350 / DNS rebinding: one resolution per connection; connect by IP.
//   - CWE-359 / CWE-200: ephemeral profile and browser context; no user cookies.
//   - CWE-94: selectors and typed text are JSON-encoded into the page script, never
//     concatenated as code.
//   - CWE-400: request-head, message and DOM size caps; per-command timeouts.
//   - SECURITY-WARNING: `no_sandbox` disables Chromium's own sandbox. It exists only
//     for root-run CI containers (Chromium refuses to start as root otherwise) and
//     defaults to false. INSECURE — DEV ONLY.
// Platform: Unix (the DevTools pipe uses fd 3/4). On other platforms `launch`
//          returns `Refused`; see docs/features/mcp-nx.md.
// Dependencies: std, serde_json, libc (Unix, existing pin), sibling proc module.
// =============================================================================

use super::{McpNxError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

/// Longest proxy request head.
pub const MAX_HEAD: usize = 64 * 1024;
/// Most concurrent proxied connections.
pub const MAX_CONNS: usize = 64;
/// Longest DevTools message.
pub const MAX_CDP_MESSAGE: usize = 64 * 1024 * 1024;
/// Longest DOM / text returned to the model.
pub const MAX_DOM_CHARS: usize = 2 * 1024 * 1024;

/// True for addresses a browser tool must never reach (CWE-918).
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(m) = v6.to_ipv4_mapped() {
                return forbidden_v4(m);
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link local fe80::/10
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 (may embed private v4)
                || (s[0] == 0x2002) // 6to4 (embeds v4)
        }
    }
}

fn forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF 192.0.0/24
        || (o[0] == 198 && (18..20).contains(&o[1])) // benchmarking
        || o[0] >= 240 // reserved
}

/// Name resolution used by the proxy (system DNS in production, a map in tests).
pub trait Resolver: Send + Sync {
    /// All addresses for `host`.
    fn resolve(&self, host: &str, port: u16) -> Vec<IpAddr>;
}

/// System DNS.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> Vec<IpAddr> {
        (host, port)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip()).collect())
            .unwrap_or_default()
    }
}

/// Fixed map resolver (tests and air-gapped intranets).
pub struct MapResolver(pub BTreeMap<String, Vec<IpAddr>>);

impl Resolver for MapResolver {
    fn resolve(&self, host: &str, _port: u16) -> Vec<IpAddr> {
        self.0.get(host).cloned().unwrap_or_default()
    }
}

/// Egress policy for one browser session.
#[derive(Debug, Clone, Default)]
pub struct EgressPolicy {
    /// Allowed hosts: exact `example.com` or suffix `*.example.com` (lower-case).
    pub allow_domains: Vec<String>,
    /// Plain `http://` allowed (default false: HTTPS CONNECT only).
    pub allow_plain_http: bool,
    /// Operator-approved private endpoints, bound to one host name and one exact ip:port
    /// (e.g. `("wiki.corp", 10.1.2.3:443)`). Another name resolving to the same address
    /// is still refused, so the exception cannot be reused for DNS rebinding.
    pub private_exceptions: Vec<(String, SocketAddr)>,
}

/// One proxy decision (for the audit log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Host as requested.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Allowed?
    pub allowed: bool,
    /// Reason code: `ok`, `not_allow_listed`, `private_ip`, `no_address`, `scheme`, `bad_request`.
    pub reason: &'static str,
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl EgressPolicy {
    /// True when `host` is on the allow-list (IP literals never are).
    pub fn host_allowed(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        if h.parse::<IpAddr>().is_ok() || !valid_host(&h) {
            return false;
        }
        self.allow_domains
            .iter()
            .any(|d| match d.strip_prefix("*.") {
                Some(suffix) => h.ends_with(&format!(".{suffix}")),
                None => h == *d,
            })
    }

    /// Resolves and checks one destination; returns the single address to connect to.
    pub fn admit(
        &self,
        resolver: &dyn Resolver,
        host: &str,
        port: u16,
    ) -> std::result::Result<SocketAddr, &'static str> {
        if !self.host_allowed(host) {
            return Err("not_allow_listed");
        }
        let host = host.to_ascii_lowercase();
        let ips = resolver.resolve(&host, port);
        if ips.is_empty() {
            return Err("no_address");
        }
        // SECURITY: every resolved address must be public (or an exact operator exception);
        // one bad answer refuses the host, so a mixed public/private answer cannot be used
        // for DNS rebinding (CWE-350).
        for ip in &ips {
            let excepted = self
                .private_exceptions
                .iter()
                .any(|(h, a)| *h == host && *a == SocketAddr::new(*ip, port));
            if is_forbidden_ip(*ip) && !excepted {
                return Err("private_ip");
            }
        }
        Ok(SocketAddr::new(ips[0], port))
    }
}

/// Filtering HTTP proxy on 127.0.0.1 (CONNECT for HTTPS, absolute-form for HTTP).
pub struct EgressProxy {
    /// Listening address (loopback).
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    log: Arc<Mutex<Vec<Decision>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn split_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    if s.starts_with('[') {
        return None; // IPv6 literals are never allow-listed
    }
    match s.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((s.to_string(), default_port)),
    }
}

fn pump(mut a: TcpStream, mut b: TcpStream) {
    let (mut a2, mut b2) = match (a.try_clone(), b.try_clone()) {
        (Ok(x), Ok(y)) => (x, y),
        _ => return,
    };
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
        let _ = b2.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut b, &mut a);
    let _ = a.shutdown(Shutdown::Write);
    let _ = t.join();
}

fn handle(
    client: TcpStream,
    policy: &EgressPolicy,
    resolver: &dyn Resolver,
    log: &Mutex<Vec<Decision>>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let mut reader = BufReader::new(match client.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    });
    let mut head = Vec::new();
    // SECURITY: bounded request head (CWE-400).
    loop {
        let mut line = Vec::new();
        match reader
            .by_ref()
            .take(MAX_HEAD as u64)
            .read_until(b'\n', &mut line)
        {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        head.extend_from_slice(&line);
        if line == b"\r\n" || line == b"\n" || head.len() > MAX_HEAD {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let first = text.lines().next().unwrap_or("");
    let mut parts = first.split(' ');
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let deny = |mut c: &TcpStream, host: String, port: u16, reason: &'static str| {
        if let Ok(mut l) = log.lock() {
            if l.len() < 10_000 {
                l.push(Decision {
                    host,
                    port,
                    allowed: false,
                    reason,
                });
            }
        }
        let _ = c
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    };
    let allow = |host: &str, port: u16| {
        if let Ok(mut l) = log.lock() {
            if l.len() < 10_000 {
                l.push(Decision {
                    host: host.into(),
                    port,
                    allowed: true,
                    reason: "ok",
                });
            }
        }
    };
    if method == "CONNECT" {
        let Some((host, port)) = split_host_port(target, 443) else {
            return deny(&client, target.into(), 0, "bad_request");
        };
        match policy.admit(resolver, &host, port) {
            Err(r) => deny(&client, host, port, r),
            Ok(addr) => {
                let Ok(up) = TcpStream::connect_timeout(&addr, Duration::from_secs(10)) else {
                    return deny(&client, host, port, "no_address");
                };
                allow(&host, port);
                let mut c = &client;
                let _ = c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = client.set_read_timeout(None);
                if let Ok(c2) = client.try_clone() {
                    pump(c2, up);
                }
            }
        }
        return;
    }
    let Some(rest) = target.strip_prefix("http://") else {
        return deny(&client, target.chars().take(200).collect(), 0, "scheme");
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let Some((host, port)) = split_host_port(authority, 80) else {
        return deny(&client, authority.into(), 0, "bad_request");
    };
    if !policy.allow_plain_http {
        return deny(&client, host, port, "scheme");
    }
    if authority.contains('@') {
        return deny(&client, host, port, "bad_request");
    }
    match policy.admit(resolver, &host, port) {
        Err(r) => deny(&client, host, port, r),
        Ok(addr) => {
            let Ok(mut up) = TcpStream::connect_timeout(&addr, Duration::from_secs(10)) else {
                return deny(&client, host, port, "no_address");
            };
            allow(&host, port);
            // Origin-form request line; hop-by-hop proxy headers dropped; one request per connection.
            let mut out = format!("{method} {path} HTTP/1.1\r\n");
            for l in text.lines().skip(1) {
                let lower = l.to_ascii_lowercase();
                if l.is_empty()
                    || lower.starts_with("proxy-")
                    || lower.starts_with("connection:")
                    || lower.starts_with("keep-alive:")
                {
                    continue;
                }
                out.push_str(l);
                out.push_str("\r\n");
            }
            out.push_str("Connection: close\r\n\r\n");
            if up.write_all(out.as_bytes()).is_err() {
                return;
            }
            // Request bodies (POST forms) follow the head; pump moves them and the response.
            let buffered = reader.buffer().to_vec();
            if !buffered.is_empty() && up.write_all(&buffered).is_err() {
                return;
            }
            let _ = client.set_read_timeout(None);
            if let Ok(c2) = client.try_clone() {
                pump(c2, up);
            }
        }
    }
}

impl EgressProxy {
    /// Starts the proxy on an ephemeral loopback port.
    pub fn start(policy: EgressPolicy, resolver: Arc<dyn Resolver>) -> Result<Self> {
        // SECURITY: loopback only; never reachable from the network (NIST SC-7).
        let l =
            TcpListener::bind("127.0.0.1:0").map_err(|_| McpNxError::Io("proxy bind".into()))?;
        l.set_nonblocking(true)
            .map_err(|_| McpNxError::Io("proxy".into()))?;
        let addr = l.local_addr().map_err(|_| McpNxError::Io("proxy".into()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let (s2, l2) = (Arc::clone(&stop), Arc::clone(&log));
        let policy = Arc::new(policy);
        let active = Arc::new(AtomicUsize::new(0));
        let thread = std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((c, _)) => {
                        let _ = c.set_nonblocking(false);
                        if active.load(Ordering::Relaxed) >= MAX_CONNS {
                            continue; // dropped: connection cap (CWE-400)
                        }
                        active.fetch_add(1, Ordering::Relaxed);
                        let (p, r, lg, a) = (
                            Arc::clone(&policy),
                            Arc::clone(&resolver),
                            Arc::clone(&l2),
                            Arc::clone(&active),
                        );
                        std::thread::spawn(move || {
                            handle(c, &p, r.as_ref(), &lg);
                            a.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Ok(Self {
            addr,
            stop,
            log,
            thread: Some(thread),
        })
    }

    /// Decisions so far.
    pub fn decisions(&self) -> Vec<Decision> {
        self.log.lock().map(|l| l.clone()).unwrap_or_default()
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Browser launch settings.
#[derive(Debug, Clone)]
pub struct BrowserConfig {
    /// Chromium / headless-shell binary.
    pub chromium: PathBuf,
    /// SECURITY-WARNING: disables Chromium's sandbox; only for root-run CI containers.
    /// INSECURE — DEV ONLY. Default false.
    pub no_sandbox: bool,
    /// Per-command timeout.
    pub timeout: Duration,
}

struct Cdp {
    writer: std::fs::File,
    rx: mpsc::Receiver<Value>,
    next_id: u64,
    events: Vec<Value>,
}

impl Cdp {
    fn send(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let mut msg = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        let mut bytes = serde_json::to_vec(&msg).map_err(|_| McpNxError::Invalid("cdp".into()))?;
        bytes.push(0);
        self.writer
            .write_all(&bytes)
            .map_err(|_| McpNxError::Io("browser pipe closed".into()))?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(McpNxError::Limit(format!(
                    "browser command {method} timed out"
                )));
            }
            match self.rx.recv_timeout(left) {
                Ok(v) if v.get("id").and_then(Value::as_u64) == Some(id) => {
                    if v.get("error").is_some() {
                        return Err(McpNxError::Refused(format!("browser refused {method}")));
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
                Ok(v) => {
                    if self.events.len() < 10_000 {
                        self.events.push(v);
                    }
                }
                Err(_) => {
                    return Err(McpNxError::Limit(format!(
                        "browser command {method} timed out"
                    )))
                }
            }
        }
    }

    fn wait_event(&mut self, method: &str, timeout: Duration) -> bool {
        if let Some(i) = self.events.iter().position(|e| e["method"] == method) {
            self.events.remove(i);
            return true;
        }
        let deadline = std::time::Instant::now() + timeout;
        while let Ok(v) = self
            .rx
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
        {
            if v["method"] == method {
                return true;
            }
        }
        false
    }
}

/// One isolated browser session.
pub struct BrowserSession {
    cfg: BrowserConfig,
    policy: EgressPolicy,
    proxy: EgressProxy,
    profile: PathBuf,
    child: Option<super::proc::ToolChild>,
    cdp: Cdp,
    context: String,
    session: String,
}

/// Creates a private browser profile directory under the system temp directory.
///
/// # Returns
/// A freshly created absolute path; the caller removes it when the session ends.
///
/// # Security
/// The name is 12 CSPRNG bytes (`getrandom`), so a guesser cannot pre-create or link into it, and creation
/// fails if the path already exists (`DirBuilder::create`), so a planted directory cannot be reused. On Unix
/// the mode is `0700` so other local users cannot read the profile (CWE-276); on Windows there are no mode
/// bits, so the directory is still created exclusively and the caller is the only writer.
// Called only from the `#[cfg(unix)]` block of `BrowserSession::launch`, so a `pub(crate)` attribute
// suppresses the dead-code warning on non-Unix targets without widening the API.
#[cfg_attr(not(unix), allow(dead_code))]
fn fresh_profile() -> Result<PathBuf> {
    // SECURITY: 12 CSPRNG bytes; the profile holds browsing cookies and the in-memory cache.
    let mut r = [0u8; 12];
    getrandom::getrandom(&mut r).map_err(|_| McpNxError::Io("random".into()))?;
    let p = std::env::temp_dir().join(format!("nexus-browser-{}", hex::encode(r)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        // SECURITY: private profile dir (CWE-276); create fails if it already exists.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .map_err(|_| McpNxError::Io("profile dir".into()))?;
    }
    #[cfg(not(unix))]
    std::fs::DirBuilder::new()
        .create(&p)
        .map_err(|_| McpNxError::Io("profile dir".into()))?;
    Ok(p)
}

impl BrowserSession {
    /// Starts the proxy and the browser, then opens a fresh browser context.
    ///
    /// # Errors
    /// `Refused` on non-Unix platforms; `Io` when Chromium cannot start.
    pub fn launch(
        cfg: BrowserConfig,
        policy: EgressPolicy,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (cfg, policy, resolver);
            Err(McpNxError::Refused(
                "the browser broker needs the Unix DevTools pipe".into(),
            ))
        }
        #[cfg(unix)]
        {
            let proxy = EgressProxy::start(policy.clone(), resolver)?;
            // SECURITY: private profile (0700 on Unix), then Chromium; a spawn failure removes the profile again.
            let profile = fresh_profile()?;
            let (child, writer, reader) = match spawn_chromium(&cfg, &profile, proxy.addr) {
                Ok(x) => x,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&profile);
                    return Err(e);
                }
            };
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let mut r = BufReader::new(reader);
                loop {
                    let mut buf = Vec::new();
                    match r
                        .by_ref()
                        .take(MAX_CDP_MESSAGE as u64)
                        .read_until(0, &mut buf)
                    {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    if buf.last() == Some(&0) {
                        buf.pop();
                    }
                    if let Ok(v) = serde_json::from_slice::<Value>(&buf) {
                        if tx.send(v).is_err() {
                            break;
                        }
                    }
                }
            });
            let mut me = Self {
                cdp: Cdp {
                    writer,
                    rx,
                    next_id: 0,
                    events: Vec::new(),
                },
                cfg,
                policy,
                proxy,
                profile,
                child: Some(child),
                context: String::new(),
                session: String::new(),
            };
            let t = me.cfg.timeout;
            // SECURITY: a new browser context = no cookies, storage or cache from anywhere else.
            let ctx = me.cdp.send(
                None,
                "Target.createBrowserContext",
                json!({"disposeOnDetach": true}),
                t,
            )?;
            me.context = ctx["browserContextId"].as_str().unwrap_or("").to_string();
            let tg = me.cdp.send(
                None,
                "Target.createTarget",
                json!({"url": "about:blank", "browserContextId": me.context}),
                t,
            )?;
            let target = tg["targetId"].as_str().unwrap_or("").to_string();
            let at = me.cdp.send(
                None,
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
                t,
            )?;
            me.session = at["sessionId"].as_str().unwrap_or("").to_string();
            let s = me.session.clone();
            me.cdp.send(Some(&s), "Page.enable", json!({}), t)?;
            Ok(me)
        }
    }

    fn page(&mut self, method: &str, params: Value) -> Result<Value> {
        let s = self.session.clone();
        let t = self.cfg.timeout;
        self.cdp.send(Some(&s), method, params, t)
    }

    /// Navigates and waits for the load event. The URL host is pre-checked against the
    /// allow-list (the proxy enforces it again on every connection).
    pub fn navigate(&mut self, url: &str) -> Result<()> {
        let rest = url
            .strip_prefix("https://")
            .or_else(|| {
                url.strip_prefix("http://")
                    .filter(|_| self.policy.allow_plain_http)
            })
            .ok_or_else(|| McpNxError::Refused("scheme not allowed".into()))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
        if authority.contains('@') || !self.policy.host_allowed(host) {
            return Err(McpNxError::Refused("host not on the allow-list".into()));
        }
        let r = self.page("Page.navigate", json!({"url": url}))?;
        if r.get("errorText").is_some() {
            return Err(McpNxError::Refused(
                "navigation failed (blocked or unreachable)".into(),
            ));
        }
        let t = self.cfg.timeout;
        if !self.cdp.wait_event("Page.loadEventFired", t) {
            return Err(McpNxError::Limit("page load timed out".into()));
        }
        Ok(())
    }

    fn eval(&mut self, expr: &str) -> Result<Value> {
        let r = self.page(
            "Runtime.evaluate",
            json!({"expression": expr, "returnByValue": true, "awaitPromise": true}),
        )?;
        if r.get("exceptionDetails").is_some() {
            return Err(McpNxError::Invalid("page script failed".into()));
        }
        Ok(r["result"]["value"].clone())
    }

    /// Text content of the first element matching `selector` (None when absent).
    pub fn text(&mut self, selector: &str) -> Result<Option<String>> {
        // SECURITY: the selector enters the script as a JSON string literal (CWE-94).
        let sel =
            serde_json::to_string(selector).map_err(|_| McpNxError::Invalid("selector".into()))?;
        let v = self.eval(&format!("(() => {{ const e = document.querySelector({sel}); return e ? e.textContent : null; }})()"))?;
        Ok(v.as_str().map(|s| s.chars().take(MAX_DOM_CHARS).collect()))
    }

    /// Clicks the first element matching `selector`; false when absent.
    pub fn click(&mut self, selector: &str) -> Result<bool> {
        let sel =
            serde_json::to_string(selector).map_err(|_| McpNxError::Invalid("selector".into()))?;
        Ok(self.eval(&format!("(() => {{ const e = document.querySelector({sel}); if (!e) return false; e.click(); return true; }})()"))? == json!(true))
    }

    /// Sets the value of an input matching `selector` and fires `input`; false when absent.
    pub fn type_text(&mut self, selector: &str, text: &str) -> Result<bool> {
        let sel =
            serde_json::to_string(selector).map_err(|_| McpNxError::Invalid("selector".into()))?;
        let val = serde_json::to_string(text).map_err(|_| McpNxError::Invalid("text".into()))?;
        Ok(self.eval(&format!(
            "(() => {{ const e = document.querySelector({sel}); if (!e) return false; e.value = {val}; e.dispatchEvent(new Event('input', {{bubbles: true}})); return true; }})()"
        ))? == json!(true))
    }

    /// Serialized DOM (capped).
    pub fn dom(&mut self) -> Result<String> {
        let v = self.eval("document.documentElement.outerHTML")?;
        Ok(v.as_str()
            .unwrap_or("")
            .chars()
            .take(MAX_DOM_CHARS)
            .collect())
    }

    /// PNG screenshot, base64 (as Chromium returns it).
    pub fn screenshot_png_base64(&mut self) -> Result<String> {
        let r = self.page("Page.captureScreenshot", json!({"format": "png"}))?;
        Ok(r["data"].as_str().unwrap_or("").to_string())
    }

    /// Cookies visible in this session's browser context.
    pub fn cookies(&mut self) -> Result<Vec<(String, String)>> {
        let t = self.cfg.timeout;
        let ctx = self.context.clone();
        let r = self.cdp.send(
            None,
            "Storage.getCookies",
            json!({"browserContextId": ctx}),
            t,
        )?;
        Ok(r["cookies"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|c| {
                        (
                            c["name"].as_str().unwrap_or("").to_string(),
                            c["domain"].as_str().unwrap_or("").to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    /// The proxy's allow/deny decisions so far.
    pub fn decisions(&self) -> Vec<Decision> {
        self.proxy.decisions()
    }

    /// The ephemeral profile directory (deleted on close).
    pub fn profile_dir(&self) -> &Path {
        &self.profile
    }

    /// Disposes the context, stops the browser and deletes the profile.
    pub fn close(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if !self.context.is_empty() {
            let ctx = std::mem::take(&mut self.context);
            let _ = self.cdp.send(
                None,
                "Target.disposeBrowserContext",
                json!({"browserContextId": ctx}),
                Duration::from_secs(2),
            );
        }
        if let Some(mut c) = self.child.take() {
            c.kill_tree();
        }
        // SECURITY: nothing of the session survives (CWE-359).
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

impl Drop for BrowserSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(unix)]
fn spawn_chromium(
    cfg: &BrowserConfig,
    profile: &Path,
    proxy: SocketAddr,
) -> Result<(super::proc::ToolChild, std::fs::File, std::fs::File)> {
    use std::os::fd::{FromRawFd, RawFd};
    use std::os::unix::process::CommandExt;
    let mut to_child: [RawFd; 2] = [0; 2];
    let mut from_child: [RawFd; 2] = [0; 2];
    // SAFETY: pipe(2) writes two fds into the arrays; we check the return value.
    if unsafe { libc::pipe(to_child.as_mut_ptr()) } != 0
        || unsafe { libc::pipe(from_child.as_mut_ptr()) } != 0
    {
        return Err(McpNxError::Io("pipe".into()));
    }
    // Move every pipe end to fd >= 10 with FD_CLOEXEC: no other child inherits them, and
    // the dup2 onto 3/4 below can never clobber a source fd that happens to be 3 or 4.
    for fd in to_child.iter_mut().chain(from_child.iter_mut()) {
        // SAFETY: F_DUPFD_CLOEXEC on an fd we own; the original is closed right after.
        let moved = unsafe { libc::fcntl(*fd, libc::F_DUPFD_CLOEXEC, 10) };
        // SAFETY: closing the original fd we own.
        unsafe { libc::close(*fd) };
        if moved < 0 {
            return Err(McpNxError::Io("pipe".into()));
        }
        *fd = moved;
    }
    let (child_in, child_out) = (to_child[0], from_child[1]);
    let mut c = std::process::Command::new(&cfg.chromium);
    c.args([
        "--headless",
        "--remote-debugging-pipe",
        &format!("--user-data-dir={}", profile.display()),
        &format!("--proxy-server=http://{proxy}"),
        // SECURITY: no implicit localhost bypass; loopback also goes through the proxy.
        "--proxy-bypass-list=<-loopback>",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-breakpad",
        "--disable-features=DnsOverHttps,Translate,MediaRouter,OptimizationHints",
        "--mute-audio",
        "about:blank",
    ]);
    if cfg.no_sandbox {
        // SECURITY-WARNING: INSECURE — DEV ONLY (root CI containers).
        c.arg("--no-sandbox");
    }
    c.env_clear()
        .envs(super::proc::sanitized_child_env(std::env::vars(), &[]).unwrap_or_default())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    c.process_group(0);
    // SAFETY: only async-signal-safe dup2 calls between fork and exec; they place the
    // DevTools pipe ends on fd 3 (commands in) and fd 4 (responses out) as Chromium expects.
    unsafe {
        c.pre_exec(move || {
            if libc::dup2(child_in, 3) < 0 || libc::dup2(child_out, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let spawned = c.spawn();
    // SAFETY: closing our copies of the child's ends; the child has its own.
    unsafe {
        libc::close(child_in);
        libc::close(child_out);
    }
    let child = spawned.map_err(|_| McpNxError::Io("could not start the browser".into()))?;
    // SAFETY: these fds are ours alone from here on; File takes ownership and closes them.
    let writer = unsafe { std::fs::File::from_raw_fd(to_child[1]) };
    let reader = unsafe { std::fs::File::from_raw_fd(from_child[0]) };
    Ok((super::proc::ToolChild::from_child(child), writer, reader))
}
