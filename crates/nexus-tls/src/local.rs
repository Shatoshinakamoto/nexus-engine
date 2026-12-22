// =============================================================================
// File: crates/nexus-tls/src/local.rs
// Purpose: The one HTTP client for traffic that must stay on this computer: a local model, runtime, gateway or status
//          server. Before 2026-12-22 each caller built its own client, and several used the general one, which obeys
//          HTTP_PROXY / HTTPS_PROXY / ALL_PROXY and follows redirects, so private text could leave the machine.
//          This file is compiled twice from this one source: as `nexus_tls::local` (reqwest 0.12) and, through
//          `#[path]`, as `claude_rust_core::local_http` (reqwest 0.13, a separate workspace). Keep it to calls that
//          both versions have, and take the base builder from `super::http_client_builder` only.
// Inputs / trust boundaries: URLs from settings or the command line (checked here on every request); answers from
//          whatever listens on the local port (untrusted: it may offer a redirect).
// Outputs: `LocalClient` (local addresses only), `RoutedClient` (local addresses protected, others as configured),
//          `client_for` (one client for one address), `is_local`.
// Security controls (all four are applied AFTER the caller's own settings, so a caller cannot switch them off):
//   1. CWE-918 / CWE-20: the address must be this computer, checked for every request, not only when set up.
//   2. CWE-200 / CWE-319, NIST SC-7(8), AC-4: no proxy, whatever the environment says.
//   3. CWE-601: no redirects, so a local server cannot send the text on to another address.
//   4. CWE-350: every host name resolves to loopback only, so a hosts file or DNS answer for `localhost` cannot move it.
//   Fail closed (CWE-636): an error, never the general client, when a protected client cannot be built.
// Dependencies: reqwest (already used); `reqwest::Url` for parsing. No new crate.
// =============================================================================

//! HTTP for this computer only. See `docs/features/local-only-http.md`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, ClientBuilder, Method, RequestBuilder, Url};

/// Why a local request was refused. Fixed words, never the address (CWE-209, CWE-532).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalHttpError {
    /// The address is not `http(s)` on this computer, or it carries a user name or password.
    NotLocal,
    /// The HTTP client could not start.
    Client,
}

impl std::fmt::Display for LocalHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotLocal => "the address is not on this computer",
            Self::Client => "the local network client could not start",
        })
    }
}

impl std::error::Error for LocalHttpError {}

/// Resolves every name to this computer. SECURITY: `/etc/hosts` and DNS are never asked (CWE-350).
struct LoopbackResolver;

impl Resolve for LoopbackResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        // Port 0 means "the port in the URL". IPv4 first: that is where local model servers listen by default.
        let both = [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ];
        Box::pin(std::future::ready(Ok(Box::new(both.into_iter()) as Addrs)))
    }
}

/// True when `url` is `http` or `https` on this computer: `localhost`, a loopback address (127.0.0.0/8, `::1`, or
/// 127.x written as IPv6), or the "any" address (`0.0.0.0`, `::`), which a client can only reach on its own machine.
///
/// # Security
/// The host is the one the URL parser found, so `http://127.0.0.1@evil.example` and `http://localhost.evil.example`
/// are not local (CWE-20, CWE-918).
pub fn is_local(url: &Url) -> bool {
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let host = url.host_str().unwrap_or("");
    if host == "localhost" || host == "localhost." {
        return true;
    }
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_loopback() || a.is_unspecified(),
        Ok(IpAddr::V6(a)) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

/// The caller's settings first, then the protections, so the protections always win.
fn protect(b: ClientBuilder) -> Result<Client, LocalHttpError> {
    b
        // SECURITY: ignores HTTP_PROXY, HTTPS_PROXY, ALL_PROXY and any proxy the caller set (CWE-200, NIST SC-7(8)).
        .no_proxy()
        // SECURITY: a redirect is handed back as an answer, never followed (CWE-601).
        .redirect(reqwest::redirect::Policy::none())
        // SECURITY: host names mean this computer only (CWE-350).
        .dns_resolver(Arc::new(LoopbackResolver))
        .build()
        .map_err(|_| LocalHttpError::Client)
}

/// A client that can only talk to this computer.
///
/// # Security
/// Every request is checked, so an instance passed around cannot be pointed at another machine later (CWE-918).
#[derive(Clone, Debug)]
pub struct LocalClient(Client);

impl LocalClient {
    /// Builds the client. `configure` sets time limits, headers and the like; it cannot remove the protections.
    ///
    /// # Errors
    /// [`LocalHttpError::Client`] when the network library cannot start.
    pub fn new(
        configure: impl FnOnce(ClientBuilder) -> ClientBuilder,
    ) -> Result<Self, LocalHttpError> {
        protect(configure(super::http_client_builder())).map(Self)
    }

    /// Starts a request to `url`.
    ///
    /// # Errors
    /// [`LocalHttpError::NotLocal`] unless `url` is on this computer and carries no user name or password.
    pub fn request(
        &self,
        method: Method,
        url: impl AsRef<str>,
    ) -> Result<RequestBuilder, LocalHttpError> {
        let u = Url::parse(url.as_ref()).map_err(|_| LocalHttpError::NotLocal)?;
        // SECURITY: no credentials in URLs (CWE-522); this computer only (CWE-918).
        if !is_local(&u) || !u.username().is_empty() || u.password().is_some() {
            return Err(LocalHttpError::NotLocal);
        }
        Ok(self.0.request(method, u))
    }

    /// `GET url`. Errors as [`LocalClient::request`].
    pub fn get(&self, url: impl AsRef<str>) -> Result<RequestBuilder, LocalHttpError> {
        self.request(Method::GET, url)
    }

    /// `POST url`. Errors as [`LocalClient::request`].
    pub fn post(&self, url: impl AsRef<str>) -> Result<RequestBuilder, LocalHttpError> {
        self.request(Method::POST, url)
    }
}

/// Two clients behind one face, for code whose address may be local or remote (a proxy with several upstreams).
/// Local addresses get the protected client. Every other address gets the general client exactly as before,
/// including the person's proxy.
#[derive(Clone, Debug)]
pub struct RoutedClient {
    local: Client,
    general: Client,
}

impl RoutedClient {
    /// Builds both clients with the same `configure` settings (called twice).
    ///
    /// # Errors
    /// [`LocalHttpError::Client`] when either cannot start. SECURITY: never falls back to the general one (CWE-636).
    pub fn new(configure: impl Fn(ClientBuilder) -> ClientBuilder) -> Result<Self, LocalHttpError> {
        Ok(Self {
            local: protect(configure(super::http_client_builder()))?,
            general: configure(super::http_client_builder())
                .build()
                .map_err(|_| LocalHttpError::Client)?,
        })
    }

    /// Starts a request; the address picks the client, each time.
    pub fn request(&self, method: Method, url: impl AsRef<str>) -> RequestBuilder {
        match Url::parse(url.as_ref()) {
            Ok(u) if is_local(&u) => self.local.request(method, u),
            Ok(u) => self.general.request(method, u),
            // Not a URL: the protected client reports the parse error when the request is sent.
            Err(_) => self.local.request(method, url.as_ref()),
        }
    }

    /// `GET url`.
    pub fn get(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::GET, url)
    }

    /// `PUT url`.
    pub fn put(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::PUT, url)
    }

    /// `DELETE url`.
    pub fn delete(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }

    /// `POST url`.
    pub fn post(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::POST, url)
    }
}

/// One client for one configured address: protected when `url` is on this computer, otherwise the general client
/// with the caller's settings only. Use it when every request goes to the same server.
///
/// # Errors
/// [`LocalHttpError::Client`] when the client cannot start.
pub fn client_for(
    url: &Url,
    configure: impl FnOnce(ClientBuilder) -> ClientBuilder,
) -> Result<Client, LocalHttpError> {
    let b = configure(super::http_client_builder());
    if is_local(url) {
        protect(b)
    } else {
        b.build().map_err(|_| LocalHttpError::Client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses of this computer are local; look-alikes, other machines and other schemes are not.
    #[test]
    fn only_this_computer_is_local() {
        for u in [
            "http://127.0.0.1:11434",
            "http://127.9.9.9/x",
            "http://LOCALHOST:1",
            "http://localhost.:1",
            "https://[::1]:8443/v1",
            "http://[::ffff:127.0.0.1]/",
            "http://0.0.0.0:11434",
            "http://2130706433/", // 127.0.0.1 as one number: the URL parser turns it into 127.0.0.1
        ] {
            assert!(is_local(&Url::parse(u).unwrap()), "{u}");
        }
        for u in [
            "http://localhost.evil.example/",
            "http://127.0.0.1.evil.example/",
            "http://127.0.0.1@evil.example/",
            "http://evil.example/127.0.0.1",
            "http://192.168.1.5/",
            "http://10.0.0.1/",
            "http://169.254.169.254/",
            "http://[fe80::1]/",
            "http://[::ffff:192.0.2.1]/",
            "ftp://127.0.0.1/",
        ] {
            assert!(!is_local(&Url::parse(u).unwrap()), "{u}");
        }
    }

    /// The local client refuses every address that is not this computer, for each request.
    #[test]
    fn local_client_refuses_other_machines() {
        let c = LocalClient::new(|b| b).unwrap();
        assert!(c.get("http://127.0.0.1:1/").is_ok());
        for u in [
            "http://192.168.1.5/",
            "https://example.com/",
            "http://user:pw@127.0.0.1/",
            "http://user@localhost/",
            "nonsense",
        ] {
            assert_eq!(c.post(u).err(), Some(LocalHttpError::NotLocal), "{u}");
        }
    }
}
