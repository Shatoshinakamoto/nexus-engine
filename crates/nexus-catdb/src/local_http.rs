// =============================================================================
// File: crates/nexus-catdb/src/local_http.rs
// Purpose: The blocking (ureq) twin of `nexus_tls::local`: the one client that this workspace's non-async code uses to
//          ask a model on this computer (summaries, notebook answers and speech, the browser agent's planner).
//          It lives here because both users, nexus-catdb and nexus-proxy, already depend on this crate and on ureq.
// Inputs / trust boundaries: an endpoint from settings or the command line (checked); answers from whatever listens on
//          the local port (untrusted: it may offer a redirect).
// Outputs: `loopback_base` (the checked address) and `local_agent` (the client).
// Security controls: CWE-918 (address on this computer, checked again for every connection), CWE-200 / NIST SC-7(8)
//          (no proxy whatever the environment says), CWE-601 (no redirects), CWE-350 (`localhost` is pinned; the hosts
//          file and DNS are never asked), CWE-400 (a time limit is required).
// Dependencies: ureq =3.5.2 (exact pin, already used here). Its resolver trait is outside ureq's version promise, so the
//          exact pin matters: read this file again when ureq is updated.
// =============================================================================

//! Blocking HTTP for this computer only. See `docs/features/local-only-http.md`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// The base of a plain-HTTP address on this computer (`http://host[:port]`), or None for anything else.
///
/// # Security
/// An allow-list of three hosts and a numeric port; a path, a query or a user name is refused (CWE-20, CWE-918).
pub fn loopback_base(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?.trim_end_matches('/');
    let (host, port) = if let Some(r) = rest.strip_prefix("[::1]") {
        ("[::1]", r)
    } else {
        match rest.find(':') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        }
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return None;
    }
    if !port.is_empty() {
        let p = port.strip_prefix(':')?;
        if p.is_empty()
            || p.len() > 5
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.parse::<u32>().ok()? > 65535
        {
            return None;
        }
    }
    Some(format!("http://{host}{port}"))
}

/// Gives loopback addresses for this computer's names and refuses every other host, for each connection.
#[derive(Debug)]
struct LoopbackResolver;

impl Resolver for LoopbackResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let port = uri.port_u16().unwrap_or(80);
        let mut out = self.empty();
        match uri.host().unwrap_or("").trim_matches(['[', ']']) {
            // SECURITY: the name is pinned; the hosts file and DNS are not asked (CWE-350).
            "localhost" => {
                out.push(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
                out.push(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
            }
            h => match h.parse::<IpAddr>() {
                Ok(ip) if ip.is_loopback() => out.push(SocketAddr::new(ip, port)),
                // SECURITY: never connect to another machine, whatever the caller passed (CWE-918).
                _ => return Err(ureq::Error::HostNotFound),
            },
        }
        Ok(out)
    }
}

/// A client that can only talk to this computer. A 3xx, 4xx or 5xx answer is handed back, not turned into an error.
///
/// # Security
/// See the file header: no proxy, no redirects, pinned names, other hosts refused, bounded by `timeout`.
pub fn local_agent(timeout: Duration) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build();
    ureq::Agent::with_parts(config, DefaultConnector::default(), LoopbackResolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hosts that are not this computer get no connection; `localhost` works.
    #[test]
    fn only_this_computer_is_reached() {
        let agent = local_agent(Duration::from_secs(2));
        for u in [
            "http://192.0.2.1/",
            "http://example.invalid/",
            "http://localhost.example/",
            "http://0.0.0.0/",
        ] {
            assert!(
                matches!(agent.get(u).call(), Err(ureq::Error::HostNotFound)),
                "{u}"
            );
        }
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut s, _) = socket.accept().unwrap();
            let _ = s.read(&mut [0u8; 1024]);
            // A redirect: it must come back as the answer, not be followed.
            let _ = s.write_all(b"HTTP/1.1 307 Temporary Redirect\r\nlocation: http://192.0.2.1/\r\ncontent-length: 0\r\n\r\n");
        });
        let r = agent
            .get(&format!("http://localhost:{port}/"))
            .call()
            .unwrap();
        assert_eq!(r.status().as_u16(), 307);
    }
}
