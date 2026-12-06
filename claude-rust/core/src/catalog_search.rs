//! File: claude-rust/core/src/catalog_search.rs
//!
//! Purpose: `catalog.search`: searches the Hugging Face or Ollama model catalog from the privileged side and
//! returns normalised rows (crate::catalog). This is the only call the app makes to the internet on its own, and
//! only when the person searches. Port of claude-electron `src/main/catalog-search.ts`.
//! Inputs: a source id and a query from the window (untrusted); the catalog's JSON answer (untrusted).
//! Outputs: `{ok, items, error?}` with at most 50 validated rows.
//! Security:
//!  - Refused while catalog search is turned off in Settings › Privacy (privacy lock, plan section 4.6).
//!  - Fixed https host per source, checked again right before the request; redirects are refused and only
//!    https is allowed, so the answer always comes from the expected host (CWE-918, CWE-601, CWE-319).
//!  - TLS with certificate and host-name checks through rustls and the platform verifier (OS trust store);
//!    never disabled (CWE-295). The system's proxy settings apply, as for any other internet request.
//!  - 10 s timeout and a 2 MiB cap on the answer, read incrementally (CWE-400).
//!  - The request carries no cookies, credentials or personal data; the user agent is a generic product name.
//!  - Rows are type-checked and links rebuilt from validated ids (CWE-20, CWE-601).
//!
//! Dependencies: reqwest (rustls), crate::catalog; the fetcher is a trait so tests run without the network.

use std::time::Duration;

use serde_json::{json, Value};

use crate::approvals::BoxFuture;
use crate::catalog::{assert_catalog_url, catalog_request, normalize_catalog};
use crate::js::utf16_len;
use crate::limits::{CATALOG_TIMEOUT_MS, MAX_CATALOG_QUERY_CHARS, MAX_CATALOG_REPLY_BYTES};

/// Why a catalog request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The time limit passed.
    Timeout,
    /// Connection, TLS, redirect or other transport failure.
    Unreachable,
    /// The answer was larger than the cap.
    TooLarge,
}

/// A successful HTTP exchange.
pub struct FetchReply {
    pub status: u16,
    pub text: String,
}

/// One general HTTP exchange for the MCP client and its OAuth sign-in (crate::mcp_bridge).
pub struct HttpCall {
    /// "GET" or "POST".
    pub method: &'static str,
    pub url: String,
    /// Request headers; `authorization` values are marked sensitive by the client.
    pub headers: Vec<(&'static str, String)>,
    pub body: Option<String>,
    pub timeout: Duration,
    pub max_bytes: usize,
}

/// The parts of an answer the MCP client reads.
pub struct HttpAnswer {
    pub status: u16,
    pub content_type: String,
    pub session_id: Option<String>,
    pub www_authenticate: Option<String>,
    pub text: String,
}

/// The HTTP client for catalog requests (reqwest in the app, a fake in tests).
pub trait Fetcher: Send + Sync {
    /// GET `url` with `accept: application/json`, no redirects, no credentials; reads at most `max_bytes`.
    fn get(
        &self,
        url: String,
        timeout: Duration,
        max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>>;

    /// Like [`Fetcher::get`] but sends `authorization: Bearer <token>` (desktop phase 8, Connections test).
    /// The default refuses, so a client that was not built for credentials never sends one.
    /// Security: callers pass only an https URL the person confirmed for this key (crate::connections).
    fn get_bearer(
        &self,
        _url: String,
        _bearer: String,
        _timeout: Duration,
        _max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        Box::pin(async { Err(FetchError::Unreachable) })
    }

    /// Like [`Fetcher::get`] with one extra request header (for example Brave Search's `x-subscription-token`).
    /// The default refuses. Security: callers pass only an address the person confirmed for that key.
    fn get_header(
        &self,
        _url: String,
        _name: &'static str,
        _value: String,
        _timeout: Duration,
        _max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        Box::pin(async { Err(FetchError::Unreachable) })
    }

    /// POSTs a JSON body (plan DEV-27, chat through a Connection), with `authorization: Bearer` when a key is
    /// given. The default refuses. Security: callers pass only a connection's confirmed https address.
    fn post_json(
        &self,
        _url: String,
        _body: String,
        _bearer: Option<String>,
        _timeout: Duration,
        _max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        Box::pin(async { Err(FetchError::Unreachable) })
    }

    /// One general exchange (MCP connectors, owner request 2026-12-06): https only, no redirects, capped. The
    /// default refuses. Security: callers pass only a connector's confirmed address or endpoints from its checked
    /// OAuth metadata (crate::mcp_oauth::check_endpoint).
    fn send(&self, _call: HttpCall) -> BoxFuture<Result<HttpAnswer, FetchError>> {
        Box::pin(async { Err(FetchError::Unreachable) })
    }

    /// Reads a public web page (plan DEV-26): https only, every address the name resolves to must be public
    /// (crate::web::is_public_ip), the connection goes only to those checked addresses, and each of at most
    /// [`crate::web::MAX_REDIRECTS`] redirects is checked the same way. Non-text answers come back with status 415.
    /// The default refuses.
    fn fetch_page(
        &self,
        _url: String,
        _timeout: Duration,
        _max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        Box::pin(async { Err(FetchError::Unreachable) })
    }
}

/// The real client: rustls with the platform verifier, system proxy, https only, no redirects, no cookies.
pub struct ReqwestFetcher {
    client: reqwest::Client,
    /// For local model servers only (Connections kind `local`, owner request 2026-12-06): allows plain http, never
    /// uses the system proxy, never follows redirects. Used only when [`ReqwestFetcher::client_for`] finds a
    /// loopback or private-network host in the address.
    local: reqwest::Client,
}

impl ReqwestFetcher {
    /// @throws reqwest::Error when the TLS backend cannot start.
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            // SECURITY: never follow a redirect, so the answer comes from the checked host (CWE-601, CWE-918).
            .redirect(reqwest::redirect::Policy::none())
            // SECURITY: https only (CWE-319); certificate checks stay on (CWE-295).
            .https_only(true)
            .user_agent("NEXUS-Desktop")
            .connect_timeout(Duration::from_millis(CATALOG_TIMEOUT_MS))
            .build()?;
        let local = reqwest::Client::builder()
            // SECURITY: no redirects, so a local server cannot bounce the request (and a key) elsewhere (CWE-601).
            .redirect(reqwest::redirect::Policy::none())
            // A local address must not be sent through a proxy (it would leave the machine).
            .no_proxy()
            .user_agent("NEXUS-Desktop")
            .connect_timeout(Duration::from_millis(CATALOG_TIMEOUT_MS))
            .build()?;
        Ok(ReqwestFetcher { client, local })
    }

    /// The client for `url`: the https-only client for https addresses on any host; the local client for
    /// addresses whose host is loopback or a private-network IP literal (crate::connections::is_local_host);
    /// None (refused) for plain http anywhere else.
    /// Security: plain http is never used for a public host, checked here again whatever the caller did (CWE-319).
    fn client_for(&self, url: &str) -> Option<reqwest::Client> {
        let u = url::Url::parse(url).ok()?;
        let local = crate::connections::is_local_host(u.host_str().unwrap_or(""));
        match u.scheme() {
            "https" if local => Some(self.local.clone()),
            "https" => Some(self.client.clone()),
            "http" if local => Some(self.local.clone()),
            _ => None,
        }
    }
}

impl ReqwestFetcher {
    /// One GET with an optional bearer token; shared by `get` and `get_bearer`.
    fn fetch(
        &self,
        url: String,
        bearer: Option<String>,
        timeout: Duration,
        max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        // SECURITY: https anywhere; plain http only to this computer or the private network (CWE-319).
        let Some(client) = self.client_for(&url) else {
            return Box::pin(async { Err(FetchError::Unreachable) });
        };
        Box::pin(async move {
            let work = async {
                let mut req = client
                    .get(&url)
                    .header(reqwest::header::ACCEPT, "application/json");
                if let Some(token) = bearer {
                    // SECURITY: the token is marked sensitive so it is left out of reqwest's debug output (CWE-532).
                    let mut value =
                        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                            .map_err(|_| FetchError::Unreachable)?;
                    value.set_sensitive(true);
                    req = req.header(reqwest::header::AUTHORIZATION, value);
                }
                let mut res = req.send().await.map_err(|_| FetchError::Unreachable)?;
                let status = res.status().as_u16();
                let mut body: Vec<u8> = Vec::new();
                // SECURITY: read incrementally and stop at the cap (CWE-400).
                while let Some(chunk) = res.chunk().await.map_err(|_| FetchError::Unreachable)? {
                    if body.len() + chunk.len() > max_bytes {
                        return Err(FetchError::TooLarge);
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(FetchReply {
                    status,
                    text: String::from_utf8_lossy(&body).into_owned(),
                })
            };
            tokio::time::timeout(timeout, work)
                .await
                .unwrap_or(Err(FetchError::Timeout))
        })
    }
}

impl ReqwestFetcher {
    /// One GET with a named header (see [`Fetcher::get_header`]).
    fn fetch_with_header(
        &self,
        url: String,
        name: &'static str,
        value: String,
        timeout: Duration,
        max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        // SECURITY: https anywhere; plain http only to this computer or the private network (CWE-319).
        let Some(client) = self.client_for(&url) else {
            return Box::pin(async { Err(FetchError::Unreachable) });
        };
        Box::pin(async move {
            let work = async {
                let mut v = reqwest::header::HeaderValue::from_str(&value).map_err(|_| FetchError::Unreachable)?;
                // SECURITY: keys stay out of debug output (CWE-532).
                v.set_sensitive(true);
                let res = client
                    .get(&url)
                    .header(reqwest::header::ACCEPT, "application/json")
                    .header(name, v)
                    .send()
                    .await
                    .map_err(|_| FetchError::Unreachable)?;
                read_capped(res, max_bytes).await
            };
            tokio::time::timeout(timeout, work).await.unwrap_or(Err(FetchError::Timeout))
        })
    }
}

/// Reads a response body up to `max_bytes` (CWE-400).
async fn read_capped(mut res: reqwest::Response, max_bytes: usize) -> Result<FetchReply, FetchError> {
    let status = res.status().as_u16();
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| FetchError::Unreachable)? {
        if body.len() + chunk.len() > max_bytes {
            return Err(FetchError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(FetchReply { status, text: String::from_utf8_lossy(&body).into_owned() })
}

/// Reads one public page with DNS pinning and per-hop checks (see [`Fetcher::fetch_page`]).
async fn fetch_public_page(start: String, max_bytes: usize) -> Result<FetchReply, FetchError> {
    let mut url = crate::web::check_page_url(&start).map_err(|_| FetchError::Unreachable)?;
    for _hop in 0..=crate::web::MAX_REDIRECTS {
        let host = url.host_str().ok_or(FetchError::Unreachable)?.to_string();
        // SECURITY: resolve first and refuse unless every address is public; then connect only to those
        // addresses, so a second DNS answer cannot point the request inside the network (CWE-918, rebinding).
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
            .await
            .map_err(|_| FetchError::Unreachable)?
            .collect();
        if addrs.is_empty() || !addrs.iter().all(|a| crate::web::is_public_ip(a.ip())) {
            return Err(FetchError::Unreachable);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .user_agent("NEXUS-Desktop")
            .resolve_to_addrs(&host, &addrs)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| FetchError::Unreachable)?;
        let res = client
            .get(url.as_str())
            .header(reqwest::header::ACCEPT, "text/html, text/plain;q=0.9")
            .send()
            .await
            .map_err(|_| FetchError::Unreachable)?;
        if res.status().is_redirection() {
            let loc = res
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(FetchError::Unreachable)?;
            let next = url.join(loc).map_err(|_| FetchError::Unreachable)?;
            // SECURITY: each hop passes the same address rules (CWE-601, CWE-918).
            url = crate::web::check_page_url(next.as_str()).map_err(|_| FetchError::Unreachable)?;
            continue;
        }
        let ctype = res
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !(ctype.starts_with("text/html") || ctype.starts_with("text/plain") || ctype.starts_with("application/xhtml")) {
            return Ok(FetchReply { status: 415, text: String::new() });
        }
        return read_capped(res, max_bytes).await;
    }
    Err(FetchError::Unreachable)
}

impl Fetcher for ReqwestFetcher {
    fn send(&self, call: HttpCall) -> BoxFuture<Result<HttpAnswer, FetchError>> {
        // SECURITY: https anywhere; plain http only to this computer or the private network (CWE-319).
        let Some(client) = self.client_for(&call.url) else {
            return Box::pin(async { Err(FetchError::Unreachable) });
        };
        Box::pin(async move {
            let work = async {
                let mut req = match call.method {
                    "GET" => client.get(&call.url),
                    "POST" => client.post(&call.url),
                    _ => return Err(FetchError::Unreachable),
                };
                for (name, value) in call.headers {
                    let mut v = reqwest::header::HeaderValue::from_str(&value).map_err(|_| FetchError::Unreachable)?;
                    if name.eq_ignore_ascii_case("authorization") {
                        // SECURITY: tokens stay out of debug output (CWE-532).
                        v.set_sensitive(true);
                    }
                    req = req.header(name, v);
                }
                if let Some(b) = call.body {
                    req = req.body(b);
                }
                let res = req.send().await.map_err(|_| FetchError::Unreachable)?;
                let h = |n: reqwest::header::HeaderName| {
                    res.headers().get(n).and_then(|v| v.to_str().ok()).map(|v| v.chars().take(2048).collect::<String>())
                };
                let content_type = h(reqwest::header::CONTENT_TYPE).unwrap_or_default();
                let session_id = h(reqwest::header::HeaderName::from_static("mcp-session-id"));
                let www_authenticate = h(reqwest::header::WWW_AUTHENTICATE);
                let r = read_capped(res, call.max_bytes).await?;
                Ok(HttpAnswer { status: r.status, content_type, session_id, www_authenticate, text: r.text })
            };
            tokio::time::timeout(call.timeout, work).await.unwrap_or(Err(FetchError::Timeout))
        })
    }

    fn post_json(
        &self,
        url: String,
        body: String,
        bearer: Option<String>,
        timeout: Duration,
        max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        // SECURITY: https anywhere; plain http only to this computer or the private network (CWE-319).
        let Some(client) = self.client_for(&url) else {
            return Box::pin(async { Err(FetchError::Unreachable) });
        };
        Box::pin(async move {
            let work = async {
                let mut req = client
                    .post(&url)
                    .header(reqwest::header::ACCEPT, "application/json")
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body);
                if let Some(token) = bearer {
                    let mut v = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                        .map_err(|_| FetchError::Unreachable)?;
                    // SECURITY: the key stays out of debug output (CWE-532).
                    v.set_sensitive(true);
                    req = req.header(reqwest::header::AUTHORIZATION, v);
                }
                let res = req.send().await.map_err(|_| FetchError::Unreachable)?;
                read_capped(res, max_bytes).await
            };
            tokio::time::timeout(timeout, work).await.unwrap_or(Err(FetchError::Timeout))
        })
    }

    fn get_header(
        &self,
        url: String,
        name: &'static str,
        value: String,
        timeout: Duration,
        max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        self.fetch_with_header(url, name, value, timeout, max_bytes)
    }

    fn fetch_page(
        &self,
        url: String,
        timeout: Duration,
        max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        Box::pin(async move {
            tokio::time::timeout(timeout, fetch_public_page(url, max_bytes))
                .await
                .unwrap_or(Err(FetchError::Timeout))
        })
    }

    fn get(
        &self,
        url: String,
        timeout: Duration,
        max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        self.fetch(url, None, timeout, max_bytes)
    }

    fn get_bearer(
        &self,
        url: String,
        bearer: String,
        timeout: Duration,
        max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        self.fetch(url, Some(bearer), timeout, max_bytes)
    }
}

fn failure(error: impl Into<String>) -> Value {
    json!({ "ok": false, "items": [], "error": error.into() })
}

/// Runs one search.
/// @param allowed whether Settings › Privacy allows catalog search.
pub async fn search_catalog(
    source: Option<&Value>,
    query: Option<&Value>,
    allowed: bool,
    fetcher: &dyn Fetcher,
) -> Value {
    // SECURITY: the privacy switch is enforced here, not only in the interface (plan section 4.6).
    if !allowed {
        return failure("Catalog search is turned off in Settings › Privacy.");
    }
    let source_name = match source {
        Some(Value::String(s)) if s == "huggingface" || s == "ollama" => s.clone(),
        _ => return failure("Unknown catalog."),
    };
    match query {
        Some(Value::String(q)) if utf16_len(q) <= MAX_CATALOG_QUERY_CHARS => {}
        _ => {
            return failure(format!(
                "Search text can be at most {MAX_CATALOG_QUERY_CHARS} characters."
            ))
        }
    }
    let url = match catalog_request(source, query) {
        Ok(r) => r.url,
        Err(e) => return failure(e),
    };
    // SECURITY: re-check the final URL against the source's fixed host (CWE-918).
    if let Err(e) = assert_catalog_url(&source_name, &url) {
        return failure(e);
    }
    let reply = match fetcher
        .get(
            url,
            Duration::from_millis(CATALOG_TIMEOUT_MS),
            MAX_CATALOG_REPLY_BYTES,
        )
        .await
    {
        Ok(r) => r,
        Err(FetchError::TooLarge) => return failure("The catalog's answer was too large."),
        Err(FetchError::Timeout) => {
            return failure("The catalog did not answer within 10 seconds.")
        }
        Err(FetchError::Unreachable) => {
            return failure("The catalog could not be reached. Check your internet connection.")
        }
    };
    if !(200..300).contains(&reply.status) {
        return failure(format!(
            "The catalog answered with status {}. Try again later.",
            reply.status
        ));
    }
    let Ok(body) = serde_json::from_str::<Value>(&reply.text) else {
        return failure("The catalog sent an answer that could not be read.");
    };
    let items: Vec<Value> = normalize_catalog(&source_name, &body)
        .iter()
        .map(|i| i.to_value())
        .collect();
    json!({ "ok": true, "items": items })
}

#[cfg(test)]
mod tests {

    /// Plain http goes only to this computer or the private network, and never through the https-only client.
    #[test]
    fn plain_http_only_reaches_local_addresses() {
        let f = ReqwestFetcher::new().expect("client");
        assert!(f.client_for("http://127.0.0.1:1234/v1/models").is_some());
        assert!(f.client_for("http://192.168.1.5:11434/v1/models").is_some());
        assert!(f.client_for("https://api.example.com/v1/models").is_some());
        for bad in ["http://api.example.com/v1/models", "http://8.8.8.8/", "ftp://127.0.0.1/", "not a url"] {
            assert!(f.client_for(bad).is_none(), "{bad}");
        }
    }

    use super::*;
    use std::sync::Mutex;

    struct Fake {
        reply: Mutex<Option<Result<FetchReply, FetchError>>>,
        urls: Mutex<Vec<String>>,
    }

    impl Fetcher for Fake {
        fn get(
            &self,
            url: String,
            _: Duration,
            _: usize,
        ) -> BoxFuture<Result<FetchReply, FetchError>> {
            self.urls.lock().unwrap().push(url);
            let r = self
                .reply
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Err(FetchError::Unreachable));
            Box::pin(async move { r })
        }
    }

    #[tokio::test]
    async fn privacy_lock_validation_and_rows() {
        let fake = Fake {
            reply: Mutex::new(Some(Ok(FetchReply {
                status: 200,
                text: "[{\"id\":\"org/model\",\"downloads\":5}]".into(),
            }))),
            urls: Mutex::new(vec![]),
        };
        let hf = json!("huggingface");
        assert_eq!(
            search_catalog(Some(&hf), Some(&json!("q")), false, &fake).await["error"],
            "Catalog search is turned off in Settings › Privacy."
        );
        assert_eq!(
            search_catalog(Some(&json!("evil")), Some(&json!("q")), true, &fake).await["error"],
            "Unknown catalog."
        );
        assert_eq!(
            search_catalog(Some(&hf), Some(&json!("x".repeat(201))), true, &fake).await["error"],
            "Search text can be at most 200 characters."
        );
        let r = search_catalog(Some(&hf), Some(&json!("llama")), true, &fake).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["items"][0]["id"], "org/model");
        assert!(fake.urls.lock().unwrap()[0].starts_with("https://huggingface.co/"));
        assert_eq!(
            search_catalog(Some(&hf), Some(&json!("llama")), true, &fake).await["error"],
            "The catalog could not be reached. Check your internet connection."
        );
    }
}
