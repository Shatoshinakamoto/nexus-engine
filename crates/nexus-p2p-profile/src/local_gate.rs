//! File: crates/nexus-p2p-profile/src/local_gate.rs
//!
//! Purpose: the first check of every request to the local HTTP services (nexus-proxy, nexus-runtime,
//! nexus-router9): was it sent by a program or page of this computer, or by a web page that the person has open?
//! These services listen on loopback only ([`crate::check_bind`]), but a browser reaches loopback too.
//!
//! Inputs/outputs: method, headers and address of a request in, "go on" or one fixed refusal out. No body is read.
//! Trust boundary: everything in the request is chosen by the caller. A web page cannot choose `Host` and `Origin`:
//! the browser writes them, and that is what the checks use.
//!
//! Security controls (NIST SP 800-53 AC-3, SC-7; OWASP ASVS V4):
//! - DNS rebinding (CWE-350): a page of `evil.example` whose name was pointed at 127.0.0.1 is "same origin" for
//!   the browser, so it may read answers. Its `Host` still says `evil.example`, and is refused on EVERY route.
//! - Cross-site requests (CWE-352, CWE-346): a foreign `Origin` is refused on every request that is not a plain
//!   read, WebSocket handshakes included (CWE-1385). A plain read stays possible, because the browser does not show
//!   its answer to a foreign page (no `Access-Control-Allow-Origin`).
//! - Deny by default: the checks are one layer around the whole router, so a new route is covered without a list.
//! - What this does not do: tell two programs of this computer apart. That is what `NEXUS_MANAGEMENT_TOKEN` is for.
//! - Refusals are written to the program's log, at most one line a minute (NIST AU-2; CWE-779, CWE-117: no text of
//!   the caller is in it).
//!
//! Dependencies: axum's HTTP types, already pinned in the workspace; no new crate.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// Environment variable with more names under which this computer is reached, separated by commas.
pub const ALLOWED_HOSTS_ENV: &str = "NEXUS_ALLOWED_HOSTS";
/// Most names read from [`ALLOWED_HOSTS_ENV`]; the rest is left out.
const MAX_ALLOWED_HOSTS: usize = 32;

/// Why a request is refused. The text and the code are fixed (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalGateRefusal {
    /// `Host` (or the address in the request line) does not name this computer.
    ForeignHost,
    /// A page of another site asks for something that is not a plain read.
    ForeignOrigin,
}

impl LocalGateRefusal {
    /// The `code` field of the refusal, also used as the cause in a security event.
    pub fn code(self) -> &'static str {
        match self {
            Self::ForeignHost => "foreign_host_refused",
            Self::ForeignOrigin => "cross_origin_refused",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::ForeignHost => {
                "request with a non-local Host refused; if the name is yours, add it to NEXUS_ALLOWED_HOSTS"
            }
            Self::ForeignOrigin => "cross-origin request refused",
        }
    }
}

impl IntoResponse for LocalGateRefusal {
    fn into_response(self) -> Response {
        (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": self.message(), "code": self.code() })),
        )
            .into_response()
    }
}

/// Splits `name`, `name:port`, `[v6]` or `[v6]:port` and returns the name. `None` for anything else.
fn host_name(host: &str) -> Option<&str> {
    let port_ok = |p: &str| {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
    };
    let (name, rest) = match host.strip_prefix('[') {
        Some(v6) => {
            let (name, rest) = v6.split_once(']')?;
            // SECURITY: brackets hold an IPv6 address and nothing else, so `[localhost]` is no local name (CWE-20).
            name.parse::<std::net::Ipv6Addr>().ok()?;
            (name, rest)
        }
        None => match host.find(':') {
            Some(at) => host.split_at(at),
            None => (host, ""),
        },
    };
    (rest.is_empty() || rest.strip_prefix(':').is_some_and(port_ok)).then_some(name)
}

/// True when `name` is this computer: a loopback address, `localhost`, the desktop window's own `tauri.localhost`,
/// or one of `extra` (lower case).
/// SECURITY: an address cannot be pointed elsewhere by a name server, so every loopback address is fine; of the
/// names only fixed ones are, compared as a whole (`127.0.0.1.evil.example` is no match).
fn is_local_name(name: &str, extra: &[String]) -> bool {
    let name = name.to_ascii_lowercase();
    name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        || matches!(name.as_str(), "localhost" | "tauri.localhost")
        || extra.contains(&name)
}

/// The names under which Docker and Podman containers of this computer reach it. A model program in a container (a chat
/// page such as Open WebUI) sends one of them as `Host`.
/// SECURITY: `.internal` is reserved for private networks, so no site of the internet can have such a name; the two are
/// compared as a whole, and they are no allowed `Origin` (CWE-350).
const CONTAINER_HOST_NAMES: [&str; 2] = ["host.docker.internal", "host.containers.internal"];

/// Checks whether a `Host` header value names this computer, with or without a port.
pub fn is_local_host(host: &str, extra: &[String]) -> bool {
    host_name(host.trim()).is_some_and(|n| {
        is_local_name(n, extra)
            || CONTAINER_HOST_NAMES
                .iter()
                .any(|c| n.eq_ignore_ascii_case(c))
    })
}

/// Checks whether an `Origin` header value is a page of this computer: `http(s)://` with a local name, or the
/// desktop window's `tauri://localhost`. `null` (a sandboxed frame or a file) is not.
pub fn is_local_origin(origin: &str, extra: &[String]) -> bool {
    if origin == "tauri://localhost" {
        return true;
    }
    origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        // An Origin has no path; `http://localhost@evil.example` and the like are not a name and a port.
        .is_some_and(|rest| host_name(rest).is_some_and(|n| is_local_name(n, extra)))
}

/// Reads [`ALLOWED_HOSTS_ENV`].
///
/// Returns the names in lower case, and the entries that are not a plain name (for one warning at the start).
/// SECURITY: no wildcard, port, scheme or path is accepted, so one entry never opens more than the name it says
/// (CWE-942); an entry that cannot be read opens nothing.
pub fn allowed_hosts(raw: Option<&str>) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut bad = Vec::new();
    for entry in raw.unwrap_or_default().split(',').map(str::trim) {
        if entry.is_empty() {
            continue;
        }
        let ok = entry.len() <= 253
            && !entry.starts_with(['.', '-'])
            && entry
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if ok && names.len() < MAX_ALLOWED_HOSTS {
            names.push(entry.to_ascii_lowercase());
        } else {
            bad.push(entry.escape_debug().take(80).collect());
        }
    }
    (names, bad)
}

/// The check itself.
///
/// - `extra`: more names of this computer, from [`allowed_hosts`].
/// - `knows_token`: the caller sent the service's own secret, so it is no web page, and its `Host` does not matter
///   (a reverse proxy may keep the outer name). The `Origin` is still checked.
///
/// A request without `Host` passes: HTTP/1.0 programs and calls inside the process send none, and a browser always
/// sends it.
pub fn check_local_request(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    extra: &[String],
    knows_token: bool,
) -> Result<(), LocalGateRefusal> {
    if !knows_token {
        // SECURITY: every `Host` value counts, not only the first, and so does an address in the request line
        // (HTTP/2, or `GET http://evil.example/ HTTP/1.1`); two different answers must not slip through (CWE-444).
        let hosts_ok = headers
            .get_all(header::HOST)
            .iter()
            .all(|h| h.to_str().is_ok_and(|h| is_local_host(h, extra)));
        let uri_ok = uri
            .authority()
            .is_none_or(|a| is_local_host(a.as_str(), extra));
        if !hosts_ok || !uri_ok {
            return Err(LocalGateRefusal::ForeignHost);
        }
    }
    // A preflight changes nothing; the answer names no foreign origin, so the browser stops there.
    let plain_read = method == Method::OPTIONS
        || (matches!(*method, Method::GET | Method::HEAD)
            && !headers.contains_key(header::UPGRADE));
    if !plain_read {
        let origins_ok = headers
            .get_all(header::ORIGIN)
            .iter()
            .all(|o| o.to_str().is_ok_and(|o| is_local_origin(o, extra)));
        if !origins_ok {
            return Err(LocalGateRefusal::ForeignOrigin);
        }
    }
    Ok(())
}

static REFUSED: AtomicU64 = AtomicU64::new(0);
static LAST_LINE: AtomicU64 = AtomicU64::new(0);

/// Counts a refusal and returns the line for the log when the last one is at least a minute old.
/// `now` is the time in seconds; `cause` is one of this program's fixed codes.
fn refusal_line(service: &str, cause: &str, now: u64) -> Option<String> {
    REFUSED.fetch_add(1, Ordering::Relaxed);
    let last = LAST_LINE.load(Ordering::Relaxed);
    if now < last.saturating_add(60) && last != 0 {
        return None;
    }
    // Of several requests in the same moment one writes the line.
    LAST_LINE
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .ok()?;
    let n = REFUSED.swap(0, Ordering::Relaxed);
    Some(format!(
        "[{service}] refused {n} request(s) since the last such line; newest cause: {cause}"
    ))
}

/// Writes a refusal to the program's log (standard error), at most one line a minute.
/// SECURITY: a web page can repeat a refused request as often as it likes, so the lines are counted together
/// instead of filling the log (CWE-779); nothing that the caller sent is written (CWE-117).
pub fn log_refusal(service: &'static str, cause: &'static str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1);
    if let Some(line) = refusal_line(service, cause, now) {
        eprintln!("{line}");
    }
}

/// The settings of [`local_request_gate`] for one service.
pub struct LocalGate {
    service: &'static str,
    /// More names of this computer (`NEXUS_ALLOWED_HOSTS`).
    hosts: Vec<String>,
    /// Does this request carry the service's own secret?
    knows_token: Box<dyn Fn(&HeaderMap) -> bool + Send + Sync>,
    /// Called with the fixed cause of each refusal.
    on_refusal: fn(&'static str, &'static str),
}

impl LocalGate {
    /// Reads [`ALLOWED_HOSTS_ENV`] and says on standard error which entries are left out.
    ///
    /// - `service`: the program's name, for its log.
    /// - `knows_token`: true for a request with the service's own secret, compared in constant time.
    pub fn from_env(
        service: &'static str,
        knows_token: impl Fn(&HeaderMap) -> bool + Send + Sync + 'static,
    ) -> Self {
        let raw = std::env::var(ALLOWED_HOSTS_ENV).ok();
        let (hosts, bad) = allowed_hosts(raw.as_deref());
        if !bad.is_empty() {
            eprintln!(
                "[{service}] {ALLOWED_HOSTS_ENV}: left out, not a plain host name: {}",
                bad.join(", ")
            );
        }
        LocalGate {
            service,
            hosts,
            knows_token: Box::new(knows_token),
            on_refusal: log_refusal,
        }
    }

    /// Replaces what happens with a refusal besides the answer (default: [`log_refusal`]).
    pub fn on_refusal(mut self, f: fn(&'static str, &'static str)) -> Self {
        self.on_refusal = f;
        self
    }
}

/// The layer that a service puts around its whole router, outside every other layer that acts on a request.
/// It does nothing while the P2P-AI profile is on: a node is reached under real names, and the profile needs its
/// own token on every route but `/health`.
pub async fn local_request_gate(
    State(gate): State<Arc<LocalGate>>,
    req: Request,
    next: Next,
) -> Response {
    if crate::active().is_none() {
        let knows_token = (gate.knows_token)(req.headers());
        if let Err(refusal) = check_local_request(
            req.method(),
            req.uri(),
            req.headers(),
            &gate.hosts,
            knows_token,
        ) {
            (gate.on_refusal)(gate.service, refusal.code());
            return refusal.into_response();
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(list: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in list {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    fn check(method: Method, uri: &str, list: &[(&str, &str)]) -> Result<(), LocalGateRefusal> {
        check_local_request(&method, &uri.parse().unwrap(), &headers(list), &[], false)
    }

    #[test]
    fn local_names_and_look_alikes() {
        for ok in [
            "localhost",
            "LOCALHOST:3000",
            "127.0.0.1",
            "127.0.0.1:11435",
            "127.0.0.2:1",
            "[::1]",
            "[::1]:11436",
            "tauri.localhost",
            "host.docker.internal:11435",
            "host.containers.internal",
        ] {
            assert!(is_local_host(ok, &[]), "{ok}");
        }
        for bad in [
            "",
            "evil.example",
            "evil.example:11435",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "evil.example@localhost",
            "localhost@evil.example",
            "127.0.0.1:",
            "127.0.0.1:99999",
            "127.0.0.1:80:80",
            "[::1]x",
            "[localhost]",
            "::1",
            "0.0.0.0:11435",
            "192.168.1.5:11435",
            "2130706433",
            "localhost/x",
        ] {
            assert!(!is_local_host(bad, &[]), "{bad}");
        }
    }

    #[test]
    fn local_origins_and_look_alikes() {
        for ok in [
            "http://localhost:5173",
            "https://127.0.0.1",
            "http://[::1]:11435",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ] {
            assert!(is_local_origin(ok, &[]), "{ok}");
        }
        for bad in [
            "null",
            "",
            "http://evil.example",
            "http://localhost.evil.example",
            "http://localhost@evil.example",
            "http://localhost:1@evil.example",
            "file://",
            "chrome-extension://localhost",
            "tauri://evil",
            "localhost",
            "http://localhost/path",
        ] {
            assert!(!is_local_origin(bad, &[]), "{bad}");
        }
    }

    /// A page whose own name was pointed at 127.0.0.1 sends its name in `Host`: refused for reads and writes.
    #[test]
    fn a_rebound_page_is_refused_on_every_method() {
        for m in [Method::GET, Method::HEAD, Method::POST, Method::DELETE] {
            let r = check(m, "/x", &[("host", "evil.example:11435")]);
            assert_eq!(r, Err(LocalGateRefusal::ForeignHost));
        }
        // A second Host, or an address in the request line, cannot hide the first.
        let two = [("host", "127.0.0.1"), ("host", "evil.example")];
        assert!(check(Method::GET, "/x", &two).is_err());
        let line = check(
            Method::GET,
            "http://evil.example/x",
            &[("host", "127.0.0.1")],
        );
        assert!(line.is_err());
        assert!(check(Method::GET, "/x", &[("host", "127.0.0.1")]).is_ok());
        assert!(check(Method::GET, "/x", &[]).is_ok());
    }

    #[test]
    fn a_foreign_page_may_only_read() {
        let page = [("host", "127.0.0.1"), ("origin", "https://evil.example")];
        for m in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert_eq!(check(m, "/x", &page), Err(LocalGateRefusal::ForeignOrigin));
        }
        // The browser keeps the answer of a plain read from the page, and stops after a preflight.
        assert!(check(Method::GET, "/x", &page).is_ok());
        assert!(check(Method::OPTIONS, "/x", &page).is_ok());
        // It does not do that for a WebSocket.
        let socket = [page[0], page[1], ("upgrade", "websocket")];
        assert!(check(Method::GET, "/x", &socket).is_err());
        let frame = [("host", "127.0.0.1"), ("origin", "null")];
        assert!(check(Method::POST, "/x", &frame).is_err());
        let own = [("host", "127.0.0.1"), ("origin", "http://localhost:5173")];
        assert!(check(Method::POST, "/x", &own).is_ok());
    }

    /// The service's own secret stands in for the name, not for the origin.
    #[test]
    fn a_caller_with_the_token_may_use_another_name() {
        let ask = |list: &[(&str, &str)]| {
            check_local_request(
                &Method::POST,
                &"/x".parse().unwrap(),
                &headers(list),
                &[],
                true,
            )
        };
        assert!(ask(&[("host", "node.example")]).is_ok());
        assert!(ask(&[("origin", "https://evil.example")]).is_err());
    }

    #[test]
    fn more_names_are_exact_names_only() {
        let (names, bad) = allowed_hosts(Some(
            " Host.Docker.Internal ,*, *.example, http://a.example, b.example:80,,a/b,.example",
        ));
        assert_eq!(names, ["host.docker.internal"]);
        assert_eq!(bad.len(), 6);
        assert!(is_local_host("host.docker.internal:11435", &names));
        assert!(is_local_origin("http://host.docker.internal:3000", &names));
        assert!(!is_local_host("x.host.docker.internal", &names));
        assert!(allowed_hosts(None).0.is_empty());
    }

    #[test]
    fn refusals_are_counted_into_one_line_a_minute() {
        let line = |now| refusal_line("svc", "foreign_host_refused", now);
        assert!(line(1_000).unwrap().contains("refused 1 request(s)"));
        assert!(line(1_001).is_none());
        assert!(line(1_059).is_none());
        let next = line(1_060).unwrap();
        assert!(next.contains("refused 3 request(s)") && next.contains("foreign_host_refused"));
    }
}
