// =============================================================================
// Security references in this file: CWE-918, OWASP API7, CWE-350, CWE-359, CWE-200, CWE-94, CWE-400, CWE-22 (cited in the comments below).
//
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
//               screenshot, list cookies; and (NTI-10, for the browser agent in
//               browser_agent.rs) tabs inside the same context, back, settle
//               waits, compile-time-constant page functions with JSON arguments,
//               and downloads refused or stored under a random id;
//            5. on close/drop: disposes the context, kills the browser process group
//               and deletes the profile directory.
//          WebSocket connections use a second port of the same proxy (`WsGate`), because the browser cannot pause
//          them like a request; pop-ups, shared workers and WebRTC's direct UDP are switched off at launch.
// Inputs:  model-chosen URLs and CSS selectors (untrusted); operator policy.
// Outputs: page text/DOM/screenshot strings, audit decisions.
// Security controls:
//   - CWE-918 (SSRF) / OWASP API7: allow-list + public-IP check on every connection,
//     done by the proxy, so redirects, subresources and scripts are covered too. WebRTC may not send UDP past
//     the proxy.
//   - CWE-350 / DNS rebinding: one resolution per connection; connect by IP.
//   - CWE-359 / CWE-200: ephemeral profile and browser context; no user cookies.
//   - CWE-94: selectors and typed text are JSON-encoded into the page script, never
//     concatenated as code.
//   - CWE-400: request-head, message and DOM size caps; per-command timeouts; at most
//     MAX_TABS tabs; downloads over MAX_DOWNLOAD_BYTES are cancelled.
//   - CWE-22: downloads are stored under the browser's download id, never the site's name.
//   - SECURITY-WARNING: `no_sandbox` disables Chromium's own sandbox. It exists only
//     for root-run CI containers (Chromium refuses to start as root otherwise) and
//     defaults to false. INSECURE — DEV ONLY.
// Platform: Unix (the DevTools pipe uses fd 3/4). On other platforms `launch`
//          returns `Refused`; see docs/features/mcp-nx.md.
// Dependencies: std, serde_json, libc (Unix, existing pin), sibling proc module.
// =============================================================================

use super::{McpNxError, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// Longest proxy request head.
pub const MAX_HEAD: usize = 64 * 1024;
/// Most concurrent proxied connections.
pub const MAX_CONNS: usize = 64;
/// Longest DevTools message.
pub const MAX_CDP_MESSAGE: usize = 64 * 1024 * 1024;
/// Longest DOM / text returned to the model.
pub const MAX_DOM_CHARS: usize = 2 * 1024 * 1024;

/// NTI-11: the size of the rendered page (element count, visible text length, ready state), for
/// [`BrowserSession::wait_rendered`]. Runs in the isolated world.
const RENDER_SIZE_FN: &str = "() => [document.getElementsByTagName('*').length, \
     (document.body ? document.body.innerText.length : 0), document.readyState]";

/// NTI-11: the address and the rendered HTML of the page, cut at `a.max` UTF-16 units, for
/// [`BrowserSession::rendered`]. Runs in the isolated world.
const RENDERED_FN: &str = "(a) => ({ url: String(location.href), \
     html: document.documentElement ? document.documentElement.outerHTML.slice(0, a.max) : '' })";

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
    /// Reason code: `ok`, `not_allow_listed`, `private_ip`, `no_address`, `scheme`, `bad_request`,
    /// `websocket_gate` (a WebSocket refused by the write gate).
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
    /// Present on the port that carries WebSocket connections only.
    ws: Option<SharedWsGate>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// The write gate for WebSocket connections.
///
/// The browser cannot pause a WebSocket the way it pauses a request (`Fetch.requestPaused` never fires for one), and
/// inside TLS the proxy cannot tell the two apart. So the browser is told to send WebSocket connections to a proxy
/// port of their own (see `spawn_chromium`), and this switch decides what happens there.
///
/// # Security
/// A WebSocket carries data both ways for as long as it lives, so closing the gate also cuts the connections that an
/// approved action opened: one yes covers that action, not everything the page sends afterwards (OWASP LLM06, NIST
/// AC-3, AC-6). The port sits below the page, so every way to open a WebSocket (page, frame, worker) is covered.
/// After an approved action no new connection is let in, and the ones it opened get a short time to do their work
/// ([`WS_QUIET`], [`WS_GRACE`]): a connection over a slow network is not even open when the click has settled.
struct WsGate {
    /// True while WebSocket connections may be opened (no write gate, or an approved action is running).
    open: bool,
    /// Number for the next connection.
    next: u64,
    /// Both ends of every living connection, so they can be cut.
    live: BTreeMap<u64, (TcpStream, TcpStream)>,
    /// Connections that were let in and are still being made to the site.
    connecting: usize,
    /// Living connections on which the site has not answered yet.
    unanswered: BTreeSet<u64>,
    /// How often everything was cut. A connection that was let in before a cut is refused after it.
    cuts: u64,
    /// When data last moved on any connection.
    moved: Instant,
    /// Refused (with the time) and passed connections since the last `take_write_log` ("WebSocket host:port").
    refused: Vec<(Instant, String)>,
    passed: Vec<String>,
}

/// After an approved action: a connection where the site has answered and nothing moved for this long has done its work
/// and is cut.
const WS_QUIET: Duration = Duration::from_secs(1);
/// After an approved action: every connection is cut after this time, whatever still moves (CWE-400).
const WS_GRACE: Duration = Duration::from_secs(5);

type SharedWsGate = Arc<Mutex<WsGate>>;

impl WsGate {
    fn new() -> Self {
        Self {
            open: true,
            next: 0,
            live: BTreeMap::new(),
            connecting: 0,
            unanswered: BTreeSet::new(),
            cuts: 0,
            moved: Instant::now(),
            refused: Vec::new(),
            passed: Vec::new(),
        }
    }

    /// Notes a refused connection; bounded, because a refused page may retry for ever (CWE-400).
    fn refuse(&mut self, host: &str, port: u16) {
        if self.refused.len() < MAX_WRITE_LOG {
            self.refused
                .push((Instant::now(), format!("WebSocket {host}:{port}")));
        }
    }

    /// Lets a connection in before it is made to the site, or refuses it (None). The caller ends it with
    /// [`Self::admit`] or [`Self::give_up`].
    fn reserve(&mut self, host: &str, port: u16) -> Option<u64> {
        if !self.open {
            self.refuse(host, port);
            return None;
        }
        self.connecting += 1;
        Some(self.cuts)
    }

    /// The site could not be reached.
    fn give_up(&mut self) {
        self.connecting -= 1;
    }

    /// Registers a connection that was let in with `ticket`, or refuses it and returns None. The check and the
    /// registration happen under one lock, so a cut at the same moment either refuses the connection or cuts it
    /// (CWE-362).
    fn admit(
        &mut self,
        ticket: u64,
        (host, port): (&str, u16),
        a: &TcpStream,
        b: &TcpStream,
    ) -> Option<u64> {
        self.connecting -= 1;
        let ends = (a.try_clone().ok(), b.try_clone().ok());
        let (true, (Some(a), Some(b))) = (ticket == self.cuts, ends) else {
            self.refuse(host, port);
            return None;
        };
        self.next += 1;
        self.moved = Instant::now();
        self.live.insert(self.next, (a, b));
        self.unanswered.insert(self.next);
        let line = format!("WebSocket {host}:{port}");
        if self.passed.len() < MAX_WRITE_LOG && !self.passed.contains(&line) {
            self.passed.push(line);
        }
        Some(self.next)
    }

    /// Data came on connection `n`, from the site or from the page.
    fn moved(&mut self, n: u64, from_site: bool) {
        self.moved = Instant::now();
        if from_site {
            self.unanswered.remove(&n);
        }
    }

    /// Connection `n` has ended.
    fn ended(&mut self, n: u64) {
        self.live.remove(&n);
        self.unanswered.remove(&n);
    }

    /// True while a connection that was let in is being made, waits for the site's first answer, or was used a moment
    /// ago.
    fn busy(&self) -> bool {
        self.connecting > 0
            || !self.unanswered.is_empty()
            || (!self.live.is_empty() && self.moved.elapsed() < WS_QUIET)
    }

    /// Opens or closes the gate; closing cuts every living connection.
    fn set_open(&mut self, open: bool) {
        self.open = open;
        if !open {
            self.cuts += 1;
            self.unanswered.clear();
            for (a, b) in std::mem::take(&mut self.live).into_values() {
                let _ = a.shutdown(Shutdown::Both);
                let _ = b.shutdown(Shutdown::Both);
            }
        }
    }
}

/// Locks the gate; a panicked connection thread must not leave it unusable or open.
fn lock_ws(g: &Mutex<WsGate>) -> std::sync::MutexGuard<'_, WsGate> {
    g.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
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

/// Copies one direction until it ends. `ws`: the WebSocket gate, the connection's number and whether `from` is the
/// site; the gate learns when data moved.
fn copy_way(mut from: TcpStream, mut to: TcpStream, ws: Option<(&Mutex<WsGate>, u64, bool)>) {
    match ws {
        None => {
            let _ = std::io::copy(&mut from, &mut to);
        }
        Some((g, id, from_site)) => {
            let mut buf = [0u8; 16 * 1024];
            loop {
                let n = match from.read(&mut buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                lock_ws(g).moved(id, from_site);
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// Moves data both ways between the browser and the site until both directions ended.
fn pump(client: TcpStream, site: TcpStream, ws: Option<(&Mutex<WsGate>, u64)>) {
    let (Ok(client2), Ok(site2)) = (client.try_clone(), site.try_clone()) else {
        return;
    };
    std::thread::scope(|t| {
        t.spawn(move || copy_way(client2, site2, ws.map(|(g, n)| (g, n, false))));
        copy_way(site, client, ws.map(|(g, n)| (g, n, true)));
    });
}

fn handle(
    client: TcpStream,
    policy: &EgressPolicy,
    resolver: &dyn Resolver,
    log: &Mutex<Vec<Decision>>,
    ws: Option<&Mutex<WsGate>>,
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
                // SECURITY: on the WebSocket port the write gate decides after the allow-list did (NIST AC-3), and
                // before the site is contacted.
                let ticket = match ws {
                    None => None,
                    Some(g) => match lock_ws(g).reserve(&host, port) {
                        Some(t) => Some((g, t)),
                        None => return deny(&client, host, port, "websocket_gate"),
                    },
                };
                let Ok(up) = TcpStream::connect_timeout(&addr, Duration::from_secs(10)) else {
                    if let Some((g, _)) = ticket {
                        lock_ws(g).give_up();
                    }
                    return deny(&client, host, port, "no_address");
                };
                let ticket = match ticket {
                    None => None,
                    Some((g, t)) => match lock_ws(g).admit(t, (&host, port), &client, &up) {
                        Some(n) => Some((g, n)),
                        None => return deny(&client, host, port, "websocket_gate"),
                    },
                };
                allow(&host, port);
                let mut c = &client;
                let _ = c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = client.set_read_timeout(None);
                if let Ok(c2) = client.try_clone() {
                    pump(c2, up, ticket);
                }
                if let Some((g, n)) = ticket {
                    lock_ws(g).ended(n);
                }
            }
        }
        return;
    }
    // Chromium opens every WebSocket with CONNECT; nothing else belongs on that port.
    if ws.is_some() {
        return deny(
            &client,
            target.chars().take(200).collect(),
            0,
            "bad_request",
        );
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
                pump(c2, up, None);
            }
        }
    }
}

impl EgressProxy {
    /// Starts the proxy on an ephemeral loopback port.
    pub fn start(policy: EgressPolicy, resolver: Arc<dyn Resolver>) -> Result<Self> {
        Self::start_port(policy, resolver, None)
    }

    /// Starts the port for WebSocket connections: the same policy, plus the [`WsGate`] (open at first).
    // Called only from the `#[cfg(unix)]` block of `BrowserSession::launch`.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn start_ws(policy: EgressPolicy, resolver: Arc<dyn Resolver>) -> Result<Self> {
        Self::start_port(policy, resolver, Some(Arc::new(Mutex::new(WsGate::new()))))
    }

    fn start_port(
        policy: EgressPolicy,
        resolver: Arc<dyn Resolver>,
        ws: Option<SharedWsGate>,
    ) -> Result<Self> {
        // SECURITY: loopback only; never reachable from the network (NIST SC-7).
        let l =
            TcpListener::bind("127.0.0.1:0").map_err(|_| McpNxError::Io("proxy bind".into()))?;
        l.set_nonblocking(true)
            .map_err(|_| McpNxError::Io("proxy".into()))?;
        let addr = l.local_addr().map_err(|_| McpNxError::Io("proxy".into()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let (s2, l2, w2) = (Arc::clone(&stop), Arc::clone(&log), ws.clone());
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
                        let (p, r, lg, a, w) = (
                            Arc::clone(&policy),
                            Arc::clone(&resolver),
                            Arc::clone(&l2),
                            Arc::clone(&active),
                            w2.clone(),
                        );
                        std::thread::spawn(move || {
                            handle(c, &p, r.as_ref(), &lg, w.as_deref());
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
            ws,
            thread: Some(thread),
        })
    }

    /// Opens or closes the WebSocket gate (no effect on the port for normal requests).
    fn set_ws_open(&self, open: bool) {
        if let Some(g) = &self.ws {
            lock_ws(g).set_open(open);
        }
    }

    /// Lets no new WebSocket connection in; the living ones stay. Returns false on the port for normal requests.
    fn stop_new_ws(&self) -> bool {
        self.ws.as_ref().is_some_and(|g| {
            lock_ws(g).open = false;
            true
        })
    }

    /// True while a WebSocket connection is being made or was used a moment ago.
    fn ws_busy(&self) -> bool {
        self.ws.as_ref().is_some_and(|g| lock_ws(g).busy())
    }

    /// Returns and clears the WebSocket gate's log: (refused with the time, passed).
    fn take_ws_log(&self) -> (Vec<(Instant, String)>, Vec<String>) {
        self.ws.as_ref().map_or_else(Default::default, |g| {
            let mut g = lock_ws(g);
            (
                std::mem::take(&mut g.refused),
                std::mem::take(&mut g.passed),
            )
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
    /// Messages from the browser, each with the time it came out of the pipe.
    rx: mpsc::Receiver<(Instant, Value)>,
    next_id: u64,
    events: Vec<Value>,
    /// Write gate (NTI-10): when on, every request is paused in the browser and only GET/HEAD/OPTIONS go on,
    /// unless `writes_allowed` is set for one approved action.
    write_gate: bool,
    /// True only while an action a person approved is running.
    writes_allowed: bool,
    /// Writes refused by the gate since the last `take_write_log` (time, "METHOD url").
    blocked: Vec<(Instant, String)>,
    /// When each tab (by its DevTools session) last opened another page.
    page_since: BTreeMap<String, Instant>,
    /// Writes let through (approved) since the last `take_write_log`.
    passed: Vec<String>,
    /// Pop-up windows closed before they could run.
    popups_closed: usize,
    /// NTI-155: message boxes of pages that were answered since the last `take_boxes`: (kind, text).
    boxes: Vec<(String, String)>,
}

/// NTI-155: most message boxes kept between two reads (CWE-400).
const MAX_BOXES: usize = 8;

/// Most write-log lines kept between two reads (CWE-400).
const MAX_WRITE_LOG: usize = 256;
/// Longest address kept in the write log. A report shows [`MAX_WRITE_LINE`] characters of a line, but cuts only after
/// a typed password was blanked: the first half of a password would no longer be recognised (CWE-532).
const MAX_LOG_URL: usize = 4096;
/// Longest line of the write log that is shown.
const MAX_WRITE_LINE: usize = 300;

/// Shortens a line of the write log for a report.
pub(crate) fn cut_line(line: &str) -> String {
    line.chars().take(MAX_WRITE_LINE).collect()
}

/// The gate's log, for the browser agent.
pub(crate) struct WriteLog {
    /// Refused writes: when the browser asked, and "METHOD url" (address up to [`MAX_LOG_URL`]) or "WebSocket host:port".
    pub refused: Vec<(Instant, String)>,
    /// When the current tab last opened another page.
    pub page_since: Option<Instant>,
    /// Writes let through.
    pub passed: Vec<String>,
    /// Pop-ups closed.
    pub popups: usize,
}

/// `Target.setAutoAttach` for a tab or frame: what it opens is attached while still paused. Without service workers,
/// which the browser session attaches ([`BrowserSession::enable_write_gate`]); the first two entries are the browser's
/// own default filter.
fn tab_auto_attach() -> Value {
    json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true, "filter": [
        {"type": "browser", "exclude": true}, {"type": "tab", "exclude": true},
        {"type": "service_worker", "exclude": true}, {}]})
}

/// The error for a browser whose pipe has closed: it ended or crashed, which is not a timeout.
fn browser_ended() -> McpNxError {
    McpNxError::Io("the browser ended".into())
}

impl Cdp {
    /// Writes one fire-and-forget command (its reply is ignored).
    fn post(&mut self, session: Option<&str>, method: &str, params: Value) {
        self.next_id += 1;
        let mut msg = json!({"id": self.next_id, "method": method, "params": params});
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        if let Ok(mut bytes) = serde_json::to_vec(&msg) {
            bytes.push(0);
            let _ = self.writer.write_all(&bytes);
        }
    }

    /// Handles browser events that must be answered at once, wherever they arrive. Returns true when `v`
    /// was consumed. `at`: when it came out of the pipe.
    ///
    /// - `Fetch.requestPaused` (write gate on): GET/HEAD/OPTIONS continue; any other method continues only
    ///   while `writes_allowed` is set, otherwise it fails with `BlockedByClient` and is logged.
    /// - `Page.javascriptDialogOpening`: a message box stops its page and every command to it, so it is answered here:
    ///   an alert is closed, a question gets Cancel, a page that is being left may be left (`NTI-155`).
    /// - `Target.attachedToTarget` from a tab's auto-attach (sent on the tab's or frame's session, a new target
    ///   still paused): a pop-up page is closed before it runs a single line; a cross-site frame gets the same write
    ///   gate and the same auto-attach (for the frames inside it) and is then resumed; anything else is resumed.
    /// - `Target.attachedToTarget` on the browser session: a service worker gets the write gate and is resumed. Attach
    ///   events for tabs the session opened itself arrive there too and are not touched.
    ///
    /// # Security
    /// The gate sits in the browser, below page JavaScript, so a page script that submits a form or calls
    /// `fetch(..., {method: "POST"})` by itself is stopped the same way as a model's click (OWASP LLM06,
    /// NIST AC-3). A dedicated worker's requests are paused on its page's session. WebSocket connections never get
    /// here; [`WsGate`] stops them. Pop-ups are refused at launch (`--block-new-web-contents`); one that is
    /// attached all the same is closed while paused (CWE-1021).
    fn intercept(&mut self, at: Instant, v: &Value) -> bool {
        let session = v["sessionId"].as_str().map(str::to_string);
        match v["method"].as_str() {
            // The main frame shows another document. The browser's own error page does not count: that is how a page
            // looks after its form was refused.
            Some("Page.frameNavigated") => {
                let f = &v["params"]["frame"];
                if f["parentId"].is_null() && f["unreachableUrl"].is_null() {
                    self.page_since.extend(session.map(|s| (s, at)));
                }
                true
            }
            Some("Fetch.requestPaused") => {
                let id = v["params"]["requestId"].as_str().unwrap_or("").to_string();
                let method = v["params"]["request"]["method"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_uppercase();
                let url: String = v["params"]["request"]["url"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(MAX_LOG_URL)
                    .collect();
                let safe = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
                if safe || self.writes_allowed {
                    if !safe && self.passed.len() < MAX_WRITE_LOG {
                        self.passed.push(format!("{method} {url}"));
                    }
                    self.post(
                        session.as_deref(),
                        "Fetch.continueRequest",
                        json!({"requestId": id}),
                    );
                } else {
                    if self.blocked.len() < MAX_WRITE_LOG {
                        self.blocked.push((at, format!("{method} {url}")));
                    }
                    // SECURITY: an unapproved state-changing request never leaves the browser.
                    self.post(
                        session.as_deref(),
                        "Fetch.failRequest",
                        json!({"requestId": id, "errorReason": "BlockedByClient"}),
                    );
                }
                true
            }
            Some("Page.javascriptDialogOpening") => {
                let p = &v["params"];
                let kind = p["type"].as_str().unwrap_or("").to_string();
                // SECURITY: a site never gets an OK that no person gave: `confirm` and `prompt` are answered with
                // Cancel, also while an approved action runs (OWASP LLM06, NIST AC-3). An alert has one button.
                let ok = matches!(kind.as_str(), "alert" | "beforeunload");
                self.post(
                    session.as_deref(),
                    "Page.handleJavaScriptDialog",
                    json!({"accept": ok}),
                );
                if kind != "beforeunload" && self.boxes.len() < MAX_BOXES {
                    let text = p["message"].as_str().unwrap_or("");
                    // Long enough for the reader to blank a typed password before the text is shortened (CWE-532).
                    self.boxes
                        .push((kind, text.chars().take(MAX_LOG_URL).collect()));
                }
                true
            }
            // Only targets attached by a tab's own auto-attach (event sent on that tab's session). They are paused,
            // except those that were running when the gate was turned on: they get the gate as well.
            // Our own attachToTarget calls for tabs we open arrive on the browser session and are left alone.
            Some("Target.attachedToTarget")
                if session.is_some() || v["params"]["targetInfo"]["type"] == "service_worker" =>
            {
                let child = v["params"]["sessionId"].as_str().unwrap_or("").to_string();
                let kind = v["params"]["targetInfo"]["type"].as_str().unwrap_or("");
                let target = v["params"]["targetInfo"]["targetId"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                match kind {
                    "page" => {
                        // SECURITY: a pop-up (window.open, target=_blank) is closed while still paused.
                        self.popups_closed += 1;
                        self.post(None, "Target.closeTarget", json!({"targetId": target}));
                    }
                    // SECURITY: a service worker sends its own requests, and a frame may hold further cross-site
                    // frames that only this frame's session can see. Without these lines both run outside the gate.
                    "iframe" | "service_worker" => {
                        if self.write_gate {
                            self.post(
                                Some(&child),
                                "Fetch.enable",
                                json!({"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}),
                            );
                            if kind == "iframe" {
                                self.post(Some(&child), "Target.setAutoAttach", tab_auto_attach());
                            }
                        }
                        self.post(Some(&child), "Runtime.runIfWaitingForDebugger", json!({}));
                    }
                    _ => self.post(Some(&child), "Runtime.runIfWaitingForDebugger", json!({})),
                }
                true
            }
            _ => false,
        }
    }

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
        self.writer.write_all(&bytes).map_err(|_| browser_ended())?;
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(McpNxError::Limit(format!(
                    "browser command {method} timed out"
                )));
            }
            match self.rx.recv_timeout(left) {
                Ok((_, v)) if v.get("id").and_then(Value::as_u64) == Some(id) => {
                    if v.get("error").is_some() {
                        return Err(McpNxError::Refused(format!("browser refused {method}")));
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
                Ok((at, v)) => self.keep(at, v),
                // The reader thread ends with the browser's pipe: the browser is gone, which is not a timeout.
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(browser_ended()),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(McpNxError::Limit(format!(
                        "browser command {method} timed out"
                    )))
                }
            }
        }
    }

    /// Answers one message or keeps it for a later wait.
    fn keep(&mut self, at: Instant, v: Value) {
        // Replies to fire-and-forget commands carry an id and no method: not events.
        // SECURITY: bounded buffer (CWE-400).
        if !self.intercept(at, &v) && v.get("method").is_some() && self.events.len() < 10_000 {
            self.events.push(v);
        }
    }

    /// The next message before `deadline`; None when there is none in time.
    /// # Errors
    /// `Io` when the browser ended.
    fn next_before(&mut self, deadline: Instant) -> Result<Option<(Instant, Value)>> {
        match self
            .rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(m) => Ok(Some(m)),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(browser_ended()),
        }
    }

    /// Answers the browser's messages for `time`.
    fn answer_for(&mut self, time: Duration) -> Result<()> {
        let deadline = Instant::now() + time;
        while let Some((at, v)) = self.next_before(deadline)? {
            self.keep(at, v);
        }
        Ok(())
    }

    /// Waits for event `method` (from `session` when given); false when it did not come in time. Unrelated events
    /// are kept (bounded) for later waits instead of being dropped, so one tab's event is never consumed by another
    /// tab's wait.
    fn wait_event(
        &mut self,
        session: Option<&str>,
        method: &str,
        timeout: Duration,
    ) -> Result<bool> {
        let matches = |e: &Value| {
            e["method"] == method && session.is_none_or(|s| e["sessionId"].as_str() == Some(s))
        };
        if let Some(i) = self.events.iter().position(matches) {
            self.events.remove(i);
            return Ok(true);
        }
        let deadline = Instant::now() + timeout;
        while let Some((at, v)) = self.next_before(deadline)? {
            if matches(&v) {
                return Ok(true);
            }
            self.keep(at, v);
        }
        Ok(false)
    }

    /// Drops queued events named `method` (stale load events from an earlier navigation).
    fn forget_events(&mut self, method: &str) {
        self.events.retain(|e| e["method"] != method);
    }

    /// Receives events for up to `timeout` and returns (and removes) those named `method`.
    fn take_events(&mut self, method: &str, timeout: Duration) -> Result<Vec<Value>> {
        let deadline = Instant::now() + timeout;
        while !self.events.iter().any(|e| e["method"] == method) {
            match self.next_before(deadline)? {
                Some((at, v)) => self.keep(at, v),
                None => break,
            }
        }
        let (hit, rest): (Vec<Value>, Vec<Value>) = std::mem::take(&mut self.events)
            .into_iter()
            .partition(|e| e["method"] == method);
        self.events = rest;
        Ok(hit)
    }
}

/// One isolated browser session.
pub struct BrowserSession {
    cfg: BrowserConfig,
    policy: EgressPolicy,
    proxy: EgressProxy,
    /// Second proxy port: WebSocket connections only.
    ws_proxy: EgressProxy,
    profile: PathBuf,
    child: Option<super::proc::ToolChild>,
    cdp: Cdp,
    context: String,
    /// DevTools session of the current tab.
    session: String,
    /// Every tab of this session: (target id, DevTools session id). Index 0 is the first tab.
    tabs: Vec<(String, String)>,
    /// Index of the current tab in `tabs`.
    cur: usize,
    /// The agent's isolated JavaScript world: (tab session, execution context id).
    world: Option<(String, i64)>,
}

/// Most tabs one session may open (CWE-400).
pub const MAX_TABS: usize = 8;
/// Longest wait for a closed tab to be gone. The browser gives a page about a second to end by itself.
const TAB_CLOSE_WAIT: Duration = Duration::from_secs(3);
/// Largest download kept after an approved download; bigger ones are cancelled (CWE-400).
pub const MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// A finished (or refused) download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadInfo {
    /// File name the site suggested (display only; the file is stored under `guid`).
    pub suggested_name: String,
    /// Stored file (`<download dir>/<guid>`), present only when `state` is `completed`.
    pub path: Option<PathBuf>,
    /// `completed`, `canceled` or `too_large`.
    pub state: String,
    /// Bytes received.
    pub bytes: u64,
    /// SHA-256 of the stored file (completed only).
    pub sha256: String,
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
            let proxy = EgressProxy::start(policy.clone(), Arc::clone(&resolver))?;
            let ws_proxy = EgressProxy::start_ws(policy.clone(), resolver)?;
            // SECURITY: private profile (0700 on Unix), then Chromium; a spawn failure removes the profile again.
            let profile = fresh_profile()?;
            let (child, writer, reader) =
                match spawn_chromium(&cfg, &profile, proxy.addr, ws_proxy.addr) {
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
                        if tx.send((Instant::now(), v)).is_err() {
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
                    write_gate: false,
                    writes_allowed: false,
                    blocked: Vec::new(),
                    page_since: BTreeMap::new(),
                    passed: Vec::new(),
                    popups_closed: 0,
                    boxes: Vec::new(),
                },
                cfg,
                policy,
                proxy,
                ws_proxy,
                profile,
                child: Some(child),
                context: String::new(),
                session: String::new(),
                tabs: Vec::new(),
                cur: 0,
                world: None,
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
            me.tabs.push((target, s));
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
        self.check_url(url)?;
        // A click that navigated earlier leaves its load event queued; without this the wait below would
        // return at once, before the new page loaded.
        self.cdp.forget_events("Page.loadEventFired");
        let r = self.page("Page.navigate", json!({"url": url}))?;
        if r.get("errorText").is_some() {
            return Err(McpNxError::Refused(
                "navigation failed (blocked or unreachable)".into(),
            ));
        }
        let t = self.cfg.timeout;
        let s = self.session.clone();
        if !self.cdp.wait_event(Some(&s), "Page.loadEventFired", t)? {
            return Err(McpNxError::Limit("page load timed out".into()));
        }
        Ok(())
    }

    /// Pre-checks a URL before the browser sees it: `https://` (or `http://` when the policy allows it), no
    /// user info, host on the allow-list. The proxy checks every connection again (CWE-918).
    pub fn check_url(&self, url: &str) -> Result<()> {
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
        Ok(())
    }

    /// Runs a page function that ships in this binary, with JSON arguments, and returns its JSON result
    /// (crate-internal: the browser agent layer uses it).
    ///
    /// # Security
    /// `func` is `&'static str`, so only script text compiled into NEXUS can run; values chosen by a model or
    /// read from a page travel only inside `args`, which enter the page as one JSON literal (CWE-94).
    ///
    /// The function runs in an isolated world (a separate JavaScript world over the same DOM, like a browser
    /// extension's content script), so page scripts cannot replace the built-ins it uses or read the state it
    /// keeps (OWASP LLM01: the page cannot lie to the agent through patched prototypes). The world lives as
    /// long as the document; after a navigation a new one is made.
    pub(crate) fn call_fn(&mut self, func: &'static str, args: &Value) -> Result<Value> {
        let a = serde_json::to_string(args).map_err(|_| McpNxError::Invalid("args".into()))?;
        let expr = format!("({func})({a})");
        for attempt in 0..2 {
            let ctx = match &self.world {
                Some((sid, c)) if *sid == self.session && attempt == 0 => *c,
                _ => self.new_world()?,
            };
            match self.page(
                "Runtime.evaluate",
                json!({"expression": expr, "returnByValue": true, "awaitPromise": true, "contextId": ctx}),
            ) {
                Ok(r) => {
                    if r.get("exceptionDetails").is_some() {
                        return Err(McpNxError::Invalid("page script failed".into()));
                    }
                    return Ok(r["result"]["value"].clone());
                }
                // The cached world died with its document (navigation): make a new one once.
                Err(McpNxError::Refused(_)) if attempt == 0 => self.world = None,
                Err(e) => return Err(e),
            }
        }
        Err(McpNxError::Refused("page script context".into()))
    }

    /// Creates the agent's isolated world in the current tab's main frame.
    fn new_world(&mut self) -> Result<i64> {
        let tree = self.page("Page.getFrameTree", json!({}))?;
        let frame = tree["frameTree"]["frame"]["id"]
            .as_str()
            .ok_or_else(|| McpNxError::Invalid("frame".into()))?
            .to_string();
        let w = self.page(
            "Page.createIsolatedWorld",
            json!({"frameId": frame, "worldName": "nexus-agent"}),
        )?;
        let ctx = w["executionContextId"]
            .as_i64()
            .ok_or_else(|| McpNxError::Invalid("world".into()))?;
        self.world = Some((self.session.clone(), ctx));
        Ok(ctx)
    }

    /// Waits until the current tab has settled after an action: when the action started a navigation, until
    /// the new document has loaded; otherwise a short quiet period. Bounded by the command timeout.
    ///
    /// The agent's page functions set the `data-nexus-mark` attribute on the root element before acting (the
    /// DOM is shared with the agent's isolated world); a new document does not have the mark, which tells a
    /// navigation apart from an in-page change. A page that fakes the mark changes only how long this waits.
    pub fn wait_settled(&mut self) -> Result<()> {
        let deadline = Instant::now() + self.cfg.timeout;
        let quiet = Instant::now() + Duration::from_millis(400);
        loop {
            std::thread::sleep(Duration::from_millis(80));
            match self.eval(
                "[document.documentElement.getAttribute('data-nexus-mark') === '1', document.readyState]",
            ) {
                Ok(v) => {
                    let marked = v[0] == json!(true);
                    let complete = v[1] == json!("complete");
                    if complete && (!marked || Instant::now() >= quiet) {
                        return Ok(());
                    }
                }
                Err(e @ McpNxError::Io(_)) => return Err(e),
                // A destroyed execution context (navigation in progress): keep polling.
                Err(_) => {}
            }
            if Instant::now() >= deadline {
                return Err(McpNxError::Limit("page did not settle".into()));
            }
        }
    }

    /// Goes one step back in the current tab's history; false when there is nothing to go back to.
    pub fn back(&mut self) -> Result<bool> {
        let h = self.page("Page.getNavigationHistory", json!({}))?;
        let cur = h["currentIndex"].as_u64().unwrap_or(0) as usize;
        let Some(prev) = cur
            .checked_sub(1)
            .and_then(|i| h["entries"].as_array().and_then(|a| a.get(i)))
        else {
            return Ok(false);
        };
        let id = prev["id"]
            .as_i64()
            .ok_or_else(|| McpNxError::Invalid("history".into()))?;
        // SECURITY: the entry was admitted when it was first visited, and the proxy checks every connection
        // again, so going back cannot reach a host that is not on the allow-list (CWE-918).
        let _ = self.call_fn(
            "() => { document.documentElement.setAttribute('data-nexus-mark', '1'); return true; }",
            &json!(null),
        );
        self.page("Page.navigateToHistoryEntry", json!({"entryId": id}))?;
        self.wait_settled()?;
        Ok(true)
    }

    /// NTI-134: sets how long one browser command or page load may take and returns the value from before. The
    /// site scout uses a short limit, so that one page that never finishes cannot use up its whole time (CWE-400);
    /// it puts the old value back when it is done.
    pub fn set_timeout(&mut self, timeout: Duration) -> Duration {
        std::mem::replace(&mut self.cfg.timeout, timeout)
    }

    /// Opens `url` in a new tab of this session's private context and makes it the current tab.
    /// Returns the new tab's number (0-based).
    ///
    /// # Errors
    /// `Limit` past [`MAX_TABS`]; `Refused` when the URL fails [`Self::check_url`].
    pub fn open_tab(&mut self, url: &str) -> Result<usize> {
        self.check_url(url)?;
        let n = self.empty_tab()?;
        self.navigate(url)?;
        Ok(n)
    }

    /// Opens an empty tab in this session's private context, behind the write gate when that is on, and makes it the
    /// current tab. Returns its number (0-based).
    ///
    /// # Errors
    /// `Limit` past [`MAX_TABS`].
    pub(crate) fn empty_tab(&mut self) -> Result<usize> {
        if self.tabs.len() >= MAX_TABS {
            return Err(McpNxError::Limit("too many tabs".into()));
        }
        let t = self.cfg.timeout;
        let ctx = self.context.clone();
        // SECURITY: the tab opens in this session's own browser context (no cookies from anywhere else).
        let tg = self.cdp.send(
            None,
            "Target.createTarget",
            json!({"url": "about:blank", "browserContextId": ctx}),
            t,
        )?;
        let target = tg["targetId"].as_str().unwrap_or("").to_string();
        let at = self.cdp.send(
            None,
            "Target.attachToTarget",
            json!({"targetId": target, "flatten": true}),
            t,
        )?;
        let sid = at["sessionId"].as_str().unwrap_or("").to_string();
        self.cdp.send(Some(&sid), "Page.enable", json!({}), t)?;
        if self.cdp.write_gate {
            self.guard_session(&sid)?;
        }
        self.tabs.push((target, sid.clone()));
        self.session = sid;
        self.cur = self.tabs.len() - 1;
        Ok(self.cur)
    }

    /// NTI-134: closes tab `n` (not the first one). The tab before it becomes the current one when `n` was. The browser
    /// ends a page that does not answer any more as well.
    ///
    /// # Errors
    /// `NotFound` for the first tab or a number that does not exist; the browser's own error when it refuses. The tab
    /// is off this session's list in every case, so [`Self::close_stray_tabs`] closes it at the latest.
    pub(crate) fn close_tab(&mut self, n: usize) -> Result<()> {
        if n == 0 || n >= self.tabs.len() {
            return Err(McpNxError::NotFound("tab".into()));
        }
        let (target, sid) = self.tabs.remove(n);
        if self.cur >= n {
            self.cur -= 1;
            self.session = self.tabs[self.cur].1.clone();
        }
        self.cdp.page_since.remove(&sid);
        let t = self.cfg.timeout;
        self.cdp
            .send(None, "Target.closeTarget", json!({"targetId": target}), t)?;
        // The browser says when the page is gone. Until then `close_stray_tabs` would take it for a pop-up.
        let end = Instant::now() + t.min(TAB_CLOSE_WAIT);
        while Instant::now() < end {
            let left = end.saturating_duration_since(Instant::now());
            let gone = self.cdp.take_events("Target.detachedFromTarget", left)?;
            if gone
                .iter()
                .any(|e| e["params"]["sessionId"] == sid.as_str())
            {
                break;
            }
        }
        // What the closed tab still had to say is of no use to the others (CWE-400).
        self.cdp.events.retain(|e| e["sessionId"] != sid.as_str());
        Ok(())
    }

    /// Makes tab `n` (0-based) the current tab.
    pub fn switch_tab(&mut self, n: usize) -> Result<()> {
        let (_, sid) = self
            .tabs
            .get(n)
            .ok_or_else(|| McpNxError::NotFound("tab".into()))?;
        self.session = sid.clone();
        self.cur = n;
        Ok(())
    }

    /// Number of open tabs.
    pub fn tab_count(&self) -> usize {
        self.tabs.len()
    }

    /// The current tab's number (0-based).
    pub fn current_tab(&self) -> usize {
        self.cur
    }

    /// Turns the write gate on for every tab (and every tab opened later): requests other than
    /// GET/HEAD/OPTIONS and WebSocket connections are refused unless [`Self::set_writes_allowed`] is on, and
    /// pop-up windows are closed. The browser agent turns it on for its whole session.
    pub fn enable_write_gate(&mut self) -> Result<()> {
        self.cdp.write_gate = true;
        self.ws_proxy.set_ws_open(self.cdp.writes_allowed);
        // SECURITY: a service worker belongs to its site, not to a tab: it goes on working when the tab shows another
        // site. Attached through the tab it would lose the gate at that moment, so the browser session holds it.
        self.cdp.send(
            None,
            "Target.setAutoAttach",
            json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true,
                   "filter": [{"type": "service_worker"}]}),
            self.cfg.timeout,
        )?;
        let sessions: Vec<String> = self.tabs.iter().map(|(_, s)| s.clone()).collect();
        for s in sessions {
            self.guard_session(&s)?;
        }
        Ok(())
    }

    /// Fetch interception + paused auto-attach on one tab session.
    fn guard_session(&mut self, sid: &str) -> Result<()> {
        let t = self.cfg.timeout;
        self.cdp.send(
            Some(sid),
            "Fetch.enable",
            json!({"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}),
            t,
        )?;
        self.cdp
            .send(Some(sid), "Target.setAutoAttach", tab_auto_attach(), t)?;
        Ok(())
    }

    /// Lets state-changing requests and WebSocket connections through (true) or refuses them again (false).
    /// Only meaningful with the write gate on; the agent sets it around one action a person approved.
    ///
    /// Turning it off refuses new writes and new connections at once. WebSocket connections that the action opened
    /// may finish: they are cut when the site has answered and nothing moved for [`WS_QUIET`], and after [`WS_GRACE`]
    /// in any case.
    pub fn set_writes_allowed(&mut self, on: bool) {
        let was = std::mem::replace(&mut self.cdp.writes_allowed, on);
        if !self.cdp.write_gate {
            return;
        }
        if was && !on && self.ws_proxy.stop_new_ws() {
            let end = Instant::now() + WS_GRACE;
            // Meanwhile the browser's other requests are answered: reads go on, writes are refused.
            while self.ws_proxy.ws_busy()
                && Instant::now() < end
                && self.cdp.answer_for(Duration::from_millis(25)).is_ok()
            {}
        }
        self.ws_proxy.set_ws_open(on);
    }

    /// Closes every page in this session's browser context that the session did not open itself (a pop-up
    /// that got past the browser's pop-up blocker). Returns how many were closed.
    ///
    /// # Security
    /// The agent only works in tabs it opened (and guarded); a stray page would run outside the write gate,
    /// so it is closed (CWE-1021). Pages are not given user gestures, so Chromium's pop-up blocker refuses
    /// most pop-ups before this point.
    pub fn close_stray_tabs(&mut self) -> Result<usize> {
        let t = self.cfg.timeout;
        let r = self.cdp.send(None, "Target.getTargets", json!({}), t)?;
        let ours: Vec<String> = self.tabs.iter().map(|(id, _)| id.clone()).collect();
        let mut closed = 0;
        for ti in r["targetInfos"].as_array().cloned().unwrap_or_default() {
            let id = ti["targetId"].as_str().unwrap_or("").to_string();
            if ti["type"] == "page"
                && ti["browserContextId"].as_str() == Some(self.context.as_str())
                && !ours.contains(&id)
            {
                let _ = self
                    .cdp
                    .send(None, "Target.closeTarget", json!({"targetId": id}), t);
                closed += 1;
            }
        }
        self.cdp.popups_closed += closed;
        Ok(closed)
    }

    /// Returns and clears the gate's log: (refused writes, approved writes, pop-ups closed). A write is
    /// `METHOD url` or `WebSocket host:port`.
    pub fn take_write_log(&mut self) -> (Vec<String>, Vec<String>, usize) {
        let log = self.write_log();
        let mut refused: Vec<String> = Vec::new();
        for (_, line) in log.refused {
            let line = cut_line(&line);
            // A page may try the same connection again and again.
            if !(line.starts_with("WebSocket ") && refused.contains(&line)) {
                refused.push(line);
            }
        }
        let passed = log.passed.iter().map(|l| cut_line(l)).collect();
        (refused, passed, log.popups)
    }

    /// [`Self::take_write_log`] with addresses that are not shortened yet and with the times that tell which page made a
    /// refused write: one that was tried after the tab opened another page belongs to that page.
    ///
    /// The page event and the write can reach this process on two ways, so a write of the first few milliseconds can
    /// still count for the page before; the person is then asked once too often.
    pub(crate) fn write_log(&mut self) -> WriteLog {
        let mut blocked = std::mem::take(&mut self.cdp.blocked);
        let mut passed = std::mem::take(&mut self.cdp.passed);
        let (ws_refused, ws_passed) = self.ws_proxy.take_ws_log();
        blocked.extend(ws_refused);
        // Without the gate nothing was approved, so an ordinary WebSocket is not listed as an approved write.
        if self.cdp.write_gate {
            passed.extend(ws_passed);
        }
        WriteLog {
            refused: blocked,
            page_since: self.cdp.page_since.get(&self.session).copied(),
            passed,
            popups: std::mem::take(&mut self.cdp.popups_closed),
        }
    }

    /// NTI-155: returns and clears the message boxes that pages showed: (kind, text). Every one was answered when it
    /// opened: `alert` closed, `confirm` and `prompt` with Cancel. The text is website content and not shortened yet.
    pub(crate) fn take_boxes(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.cdp.boxes)
    }

    /// Sets what happens to downloads in this session's context: `None` refuses them (what the browser agent
    /// uses unless a person approved one download); `Some(dir)` stores them in `dir` under a random id.
    ///
    /// # Security
    /// Files are named by the browser's download id (`allowAndName`), never by the site's suggested name, so a
    /// crafted name cannot write outside `dir` (CWE-22). The caller owns `dir` (create it 0700).
    pub fn set_downloads(&mut self, dir: Option<&Path>) -> Result<()> {
        let t = self.cfg.timeout;
        let ctx = self.context.clone();
        let params = match dir {
            None => json!({"behavior": "deny", "browserContextId": ctx}),
            Some(d) => json!({"behavior": "allowAndName", "downloadPath": d.to_string_lossy(),
                              "browserContextId": ctx, "eventsEnabled": true}),
        };
        self.cdp
            .send(None, "Browser.setDownloadBehavior", params, t)?;
        Ok(())
    }

    /// Waits (up to `timeout`) for a download started by the last action to finish, cancelling it past
    /// [`MAX_DOWNLOAD_BYTES`]. `None` when no download started.
    pub fn wait_download(&mut self, dir: &Path, timeout: Duration) -> Result<Option<DownloadInfo>> {
        let begin = self
            .cdp
            .take_events("Browser.downloadWillBegin", Duration::from_millis(1500))?;
        let Some(b) = begin.first() else {
            return Ok(None);
        };
        let guid = b["params"]["guid"].as_str().unwrap_or("").to_string();
        // SECURITY: the id becomes a file name; accept only the browser's own id shape (CWE-22).
        if guid.is_empty()
            || guid.len() > 64
            || !guid.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(McpNxError::Invalid("download id".into()));
        }
        let suggested: String = b["params"]["suggestedFilename"]
            .as_str()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(McpNxError::Limit("download timed out".into()));
            }
            for e in self.cdp.take_events(
                "Browser.downloadProgress",
                left.min(Duration::from_millis(500)),
            )? {
                if e["params"]["guid"].as_str() != Some(guid.as_str()) {
                    continue;
                }
                let got = e["params"]["receivedBytes"].as_f64().unwrap_or(0.0) as u64;
                let state = e["params"]["state"].as_str().unwrap_or("");
                if got > MAX_DOWNLOAD_BYTES {
                    let t = self.cfg.timeout;
                    let ctx = self.context.clone();
                    let _ = self.cdp.send(
                        None,
                        "Browser.cancelDownload",
                        json!({"guid": guid, "browserContextId": ctx}),
                        t,
                    );
                    let _ = std::fs::remove_file(dir.join(&guid));
                    return Ok(Some(DownloadInfo {
                        suggested_name: suggested,
                        path: None,
                        state: "too_large".into(),
                        bytes: got,
                        sha256: String::new(),
                    }));
                }
                match state {
                    "completed" => {
                        let path = dir.join(&guid);
                        let bytes =
                            std::fs::read(&path).map_err(|_| McpNxError::Io("download".into()))?;
                        return Ok(Some(DownloadInfo {
                            suggested_name: suggested,
                            path: Some(path),
                            state: "completed".into(),
                            bytes: bytes.len() as u64,
                            sha256: super::sha256_hex(&bytes),
                        }));
                    }
                    "canceled" => {
                        return Ok(Some(DownloadInfo {
                            suggested_name: suggested,
                            path: None,
                            state: "canceled".into(),
                            bytes: got,
                            sha256: String::new(),
                        }));
                    }
                    _ => {}
                }
            }
        }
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

    /// NTI-11: waits until a page that builds itself with JavaScript has stopped changing: the document has
    /// loaded and the element count and visible text length stayed the same for `quiet`. Bounded by `max` (and
    /// by the command timeout per check); a page that never settles is read as it is at `max`.
    ///
    /// # Security
    /// The check runs in the isolated world (compile-time constant, no arguments from the page), so page scripts
    /// cannot patch the built-ins it reads (CWE-94). The wait is bounded (CWE-400).
    pub fn wait_rendered(&mut self, quiet: Duration, max: Duration) -> Result<()> {
        let deadline = Instant::now() + max;
        let mut last: Option<Value> = None;
        let mut stable_since = Instant::now();
        loop {
            let now_v = match self.call_fn(RENDER_SIZE_FN, &json!({})) {
                Ok(v) => Some(v),
                Err(e @ McpNxError::Io(_)) => return Err(e),
                // A navigation in progress destroys the world: treat it as "still changing".
                Err(_) => None,
            };
            let now = Instant::now();
            let complete = now_v.as_ref().is_some_and(|v| v[2] == json!("complete"));
            if !complete || now_v != last {
                last = now_v;
                stable_since = now;
            } else if now.duration_since(stable_since) >= quiet {
                return Ok(());
            }
            if now >= deadline {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// NTI-11: the current tab's address and its rendered HTML (`outerHTML` of the root element after scripts
    /// ran), at most `max_chars` characters (and never more than [`MAX_DOM_CHARS`]).
    ///
    /// # Security
    /// Read in the isolated world, so a page cannot fake its own address or replace `outerHTML` for this reader
    /// (OWASP LLM01, CWE-94). The text is untrusted page content: callers treat it as data (site learning runs it
    /// through its own HTML extractor and secret scrubber).
    pub fn rendered(&mut self, max_chars: usize) -> Result<(String, String)> {
        let max = max_chars.min(MAX_DOM_CHARS);
        let v = self.call_fn(RENDERED_FN, &json!({ "max": max }))?;
        let url = v["url"].as_str().unwrap_or("").to_string();
        let html: String = v["html"].as_str().unwrap_or("").chars().take(max).collect();
        Ok((url, html))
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

    /// The proxy's allow/deny decisions so far (normal requests first, then WebSocket connections).
    pub fn decisions(&self) -> Vec<Decision> {
        let mut all = self.proxy.decisions();
        all.extend(self.ws_proxy.decisions());
        all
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
    ws_proxy: SocketAddr,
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
        // SECURITY: Chromium sends WebSocket connections to the `socks=` entry when there is one (RFC 6455
        // section 4.1), before the HTTPS entry. The entry may name an HTTP proxy, so they reach the gated port of
        // the same egress proxy. There is no direct fallback: a refused connection just fails.
        &format!("--proxy-server=http=http://{proxy};https=http://{proxy};socks=http://{ws_proxy}"),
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
        // SECURITY: WebRTC would send UDP straight to any address, past the egress proxy and its allow-list
        // (CWE-918). The first switch is read by the headless shell, the second by full Chrome.
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        // SECURITY: a shared worker belongs to no tab, so the write gate cannot see its requests. Chrome on Android
        // has no shared workers either, so sites work without them.
        "--disable-blink-features=SharedWorker",
        // SECURITY: the headless shell has no pop-up blocker of its own; a pop-up runs outside the gate (CWE-1021).
        "--block-new-web-contents",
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

#[cfg(test)]
mod tests {
    //! The WebSocket port of the egress proxy, without a browser: refused while the gate is closed, and cut when it
    //! closes. The browser side (every way a page can send) is in `tests/nti10_browser_agent.rs`.
    use super::*;

    /// Asks the proxy at `addr` for a tunnel to `target`; returns the stream and the status line's code.
    fn connect(addr: SocketAddr, target: &str) -> (TcpStream, String) {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(c, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && c.read(&mut b).unwrap_or(0) == 1 {
            head.push(b[0]);
        }
        let text = String::from_utf8(head).unwrap();
        (c, text.split(' ').nth(1).unwrap_or("").to_string())
    }

    #[test]
    fn the_websocket_port_refuses_and_cuts_when_the_gate_closes() {
        // An echo server that stands for the site.
        let site = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = site.local_addr().unwrap();
        std::thread::spawn(move || {
            for c in site.incoming().flatten() {
                std::thread::spawn(move || copy_way(c.try_clone().unwrap(), c, None));
            }
        });
        let policy = EgressPolicy {
            allow_domains: vec!["shop.test".into()],
            allow_plain_http: true,
            private_exceptions: vec![("shop.test".into(), to)],
        };
        let hosts = [
            ("shop.test".to_string(), vec![to.ip()]),
            ("other.test".to_string(), vec![to.ip()]),
        ];
        let p = EgressProxy::start_ws(policy, Arc::new(MapResolver(hosts.into()))).unwrap();
        let target = format!("shop.test:{}", to.port());
        // Open gate: data flows both ways.
        let (mut live, code) = connect(p.addr, &target);
        assert_eq!(code, "200");
        let mut b = [0u8; 4];
        live.write_all(b"ping").unwrap();
        live.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        // Closing the gate cuts it; the next attempts are refused and listed once.
        p.set_ws_open(false);
        assert_eq!(live.read(&mut b).unwrap_or(0), 0, "the connection was cut");
        for _ in 0..2 {
            assert_eq!(connect(p.addr, &target).1, "403");
        }
        // The allow-list still decides first, and only CONNECT is served on this port.
        let other = format!("other.test:{}", to.port());
        assert_eq!(connect(p.addr, &other).1, "403");
        let line = format!("WebSocket {target}");
        let (refused, passed) = p.take_ws_log();
        let refused: Vec<String> = refused.into_iter().map(|(_, l)| l).collect();
        assert_eq!(passed, vec![line.clone()]);
        assert!(
            !refused.is_empty() && refused.iter().all(|l| *l == line),
            "{refused:?}"
        );
        assert_eq!(p.take_ws_log(), (vec![], vec![]));
        let why: Vec<_> = p.decisions().iter().map(|d| d.reason).collect();
        assert_eq!(
            why,
            ["ok", "websocket_gate", "websocket_gate", "not_allow_listed"]
        );
        // Opened again for an approved action. When the action ends, no new connection is let in, and the living one
        // still works until it has been quiet for a second.
        p.set_ws_open(true);
        let (mut live, code) = connect(p.addr, &target);
        assert_eq!(code, "200");
        assert!(p.stop_new_ws());
        assert_eq!(connect(p.addr, &target).1, "403");
        assert!(p.ws_busy());
        live.write_all(b"last").unwrap();
        live.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"last");
        let start = Instant::now();
        while p.ws_busy() {
            assert!(
                start.elapsed() < WS_GRACE,
                "a quiet connection counts as busy"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(start.elapsed() >= WS_QUIET / 2);
        p.set_ws_open(false);
        assert_eq!(live.read(&mut b).unwrap_or(0), 0, "the connection was cut");
        // A connection that was let in before the cut and reaches the site after it is refused.
        let mut g = WsGate::new();
        let ticket = g.reserve("shop.test", 1).unwrap();
        assert!(g.busy());
        g.set_open(false);
        assert_eq!(g.admit(ticket, ("shop.test", 1), &live, &live), None);
        assert!(!g.busy() && g.live.is_empty());
    }
}
