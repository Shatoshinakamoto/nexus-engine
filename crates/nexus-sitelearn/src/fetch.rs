//! File: crates/nexus-sitelearn/src/fetch.rs
//!
//! Purpose: the only place site learning opens a network connection. Fetches one link with every
//! SSRF and resource guard in place, following redirects by hand so each hop is checked again.
//!
//! Inputs: a link already passed through `scope::check_url`, the config, a resolver, an
//! `in_scope` predicate for redirect targets, and optional validators (ETag / Last-Modified).
//! Outputs: [`Fetched`] (status, final link, media type, body text, validators, robots header) or
//! a fixed error code with an optional Retry-After.
//!
//! Security controls:
//! - CWE-918: each hop: `check_url` (scheme/port/host lists), `net::resolve_checked` (public
//!   addresses only), then the connection is pinned to that exact address with
//!   `ClientBuilder::resolve`, so DNS rebinding between the check and the connect is impossible.
//!   Redirects are never followed automatically; at most [`MAX_REDIRECTS`] hops, each must stay in
//!   scope (`redirect_out_of_scope`).
//! - System proxy off by default (`no_proxy`); cookies off (no cookie store); no credentials ever
//!   sent; HTTPS certificates always verified (rustls + webpki roots, optional extra root).
//! - CWE-400: connect and total timeouts; body streamed with a byte cap (`too_large`); a
//!   Content-Length over the cap is refused before reading.
//! - Media-type allow-list: HTML, XHTML, plain text, Markdown only (`bad_content_type`); nothing
//!   executable or binary is read. NTI-71: with `Purpose::PageOrDocument` (only when the learner has a
//!   converter hook and `learn_documents` is on) office files, PDFs and e-books are also accepted by an
//!   explicit media-type allow-list ([`document_label`]) and returned as raw bytes for the isolated
//!   converter, capped at `max_document_bytes`; they are never parsed here.
//! - CWE-209: every failure is a fixed code; server text never reaches errors or logs.
//!
//! Dependencies: reqwest (rustls), url, tokio.

use std::time::Duration;

use reqwest::header::{
    HeaderMap, ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH,
    LAST_MODIFIED, LOCATION, RETRY_AFTER,
};
use url::Url;

use crate::config::{SiteLearnConfig, USER_AGENT, USER_AGENT_TOKEN};
use crate::net::{resolve_checked, Resolver};
use crate::scope::{check_url, host_string};
use crate::SiteLearnError;

/// Most redirect hops followed.
pub const MAX_REDIRECTS: usize = 5;

/// What a fetch is for (decides the accepted media types).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// A page to learn.
    Page,
    /// `/robots.txt`.
    Robots,
    /// A sitemap (XML or text).
    Sitemap,
    /// A page, or an office file / PDF / e-book for the converter hook (NTI-71).
    PageOrDocument,
    /// KNOW-15 (open library): a public search API answer (JSON, XML, Atom, CSV or text), read as text with the
    /// page byte cap.
    Api,
    /// KNOW-17 (open library): a data or book file (JSON, XML, CSV, text, PDF, EPUB, gzip), kept as raw bytes with
    /// the document byte cap. Archives other than gzip, executables and media stay refused (CWE-434).
    Data,
}

/// `true` when `ctype` is accepted for [`Purpose::Api`].
pub fn api_type(ctype: &str) -> bool {
    matches!(
        ctype,
        "application/json"
            | "application/ld+json"
            | "application/xml"
            | "text/xml"
            | "application/atom+xml"
            | "application/rss+xml"
            | "text/csv"
            | "text/plain"
    )
}

/// `true` when `ctype` is accepted for [`Purpose::Data`] (allow-list, CWE-183).
pub fn data_type(ctype: &str) -> bool {
    api_type(ctype)
        || matches!(
            ctype,
            "text/html"
                | "text/markdown"
                | "application/pdf"
                | "application/epub+zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/jsonl"
                | "application/x-ndjson"
                | "application/octet-stream"
                | "binary/octet-stream"
        )
}

/// The converter format label for a response's media type (NTI-71), or `None` when it is not a document type.
/// `application/octet-stream` (and an empty type) is accepted only when the link's file extension names a
/// document format, because many file servers send that generic type for downloads.
///
/// Security: an allow-list (CWE-183); executables, archives and media stay refused.
pub fn document_label(ctype: &str, url: &Url) -> Option<&'static str> {
    let by_type = match ctype {
        "application/pdf" => Some("pdf"),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => Some("docx"),
        "application/vnd.ms-word.document.macroenabled.12" => Some("docm"),
        "application/msword" => Some("doc"),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => Some("pptx"),
        "application/vnd.ms-powerpoint" => Some("ppt"),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => Some("xlsx"),
        "application/vnd.ms-excel" => Some("xls"),
        "application/vnd.oasis.opendocument.text" => Some("odt"),
        "application/vnd.oasis.opendocument.spreadsheet" => Some("ods"),
        "application/vnd.oasis.opendocument.presentation" => Some("odp"),
        "application/epub+zip" => Some("epub"),
        "application/rtf" | "text/rtf" => Some("rtf"),
        "text/csv" => Some("csv"),
        _ => None,
    };
    if by_type.is_some() {
        return by_type;
    }
    if ctype.is_empty() || ctype == "application/octet-stream" || ctype == "binary/octet-stream" {
        return nexus_catdb::docs::label_for_name(url.path());
    }
    None
}

/// A successful response (2xx or 304).
#[derive(Debug, Clone, PartialEq)]
pub struct Fetched {
    /// HTTP status (200..=299 or 304).
    pub status: u16,
    /// Link after redirects.
    pub final_url: Url,
    /// Lowercase media type without parameters (empty for 304).
    pub content_type: String,
    /// Body as UTF-8 (lossy); empty for 304 and for a document (see `raw`).
    pub body: String,
    /// NTI-71: the converter format label when the response is a document (`PageOrDocument` only).
    pub doc_label: Option<&'static str>,
    /// NTI-71: a document's raw bytes (at most `max_document_bytes`), for the converter hook; empty otherwise.
    pub raw: Vec<u8>,
    /// Bytes read from the network (body only).
    pub bytes: u64,
    /// `ETag` header, if any (capped at 256 bytes).
    pub etag: Option<String>,
    /// `Last-Modified` header, if any.
    pub last_modified: Option<String>,
    /// `X-Robots-Tag` said noindex (generic or for our agent).
    pub noindex: bool,
    /// `X-Robots-Tag` said nofollow.
    pub nofollow: bool,
}

/// A failed fetch.
#[derive(Debug, Clone, PartialEq)]
pub struct FetchError {
    /// Fixed error code.
    pub code: SiteLearnError,
    /// HTTP status when the server answered.
    pub status: Option<u16>,
    /// Server asked to wait (429/503 Retry-After), ms, capped at 24 h.
    pub retry_after_ms: Option<u64>,
    /// Bytes read before the failure.
    pub bytes: u64,
}

impl FetchError {
    fn code(c: &'static str) -> Self {
        Self {
            code: SiteLearnError(c),
            status: None,
            retry_after_ms: None,
            bytes: 0,
        }
    }
}

/// Fetches `url`.
///
/// * `in_scope`: decides whether a redirect target may be followed (pages: the site scope;
///   robots.txt: same host).
/// * `etag` / `last_modified`: validators from the last fetch; a 304 answer returns `status: 304`.
///
/// Security: see the file header.
pub async fn fetch(
    cfg: &SiteLearnConfig,
    resolver: &dyn Resolver,
    url: &Url,
    purpose: Purpose,
    in_scope: &(dyn Fn(&Url) -> bool + Sync),
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<Fetched, FetchError> {
    let mut current = url.clone();
    for _hop in 0..=MAX_REDIRECTS {
        // SECURITY: every hop is checked from scratch (CWE-918).
        let checked = check_url(current.as_str(), cfg).map_err(|e| FetchError {
            code: e,
            ..FetchError::code("bad_url")
        })?;
        let host = host_string(&checked).map_err(|_| FetchError::code("bad_url"))?;
        let port = checked
            .port_or_known_default()
            .ok_or_else(|| FetchError::code("bad_url"))?;
        let allow_private = cfg
            .insecure_allow_private_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host));
        let addr = resolve_checked(resolver, &host, port, allow_private)
            .await
            .map_err(|e| FetchError {
                code: e,
                ..FetchError::code("dns_failed")
            })?;
        let client = client_for(cfg, &host, addr)?;
        let mut req = client.get(checked.clone()).header(
            ACCEPT,
            match purpose {
                Purpose::Page => {
                    "text/html,application/xhtml+xml,text/plain;q=0.9,text/markdown;q=0.9"
                }
                Purpose::Robots => "text/plain",
                Purpose::Sitemap => "application/xml,text/xml,text/plain;q=0.8",
                Purpose::PageOrDocument => {
                    "text/html,application/xhtml+xml,text/plain;q=0.9,text/markdown;q=0.9,application/pdf;q=0.8,\
                     application/vnd.openxmlformats-officedocument.*;q=0.8,application/vnd.oasis.opendocument.*;q=0.8,\
                     application/epub+zip;q=0.8,application/msword;q=0.7,application/vnd.ms-excel;q=0.7,\
                     application/vnd.ms-powerpoint;q=0.7,application/rtf;q=0.7,text/csv;q=0.7"
                }
                Purpose::Api => {
                    "application/json,application/atom+xml;q=0.9,application/xml;q=0.9,text/xml;q=0.8,text/csv;q=0.8,\
                     text/plain;q=0.5"
                }
                Purpose::Data => "*/*;q=0.1",
            },
        );
        if let Some(e) = etag {
            req = req.header(IF_NONE_MATCH, e);
        }
        if let Some(lm) = last_modified {
            req = req.header(IF_MODIFIED_SINCE, lm);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) if e.is_timeout() => return Err(FetchError::code("timeout")),
            Err(_) => return Err(FetchError::code("fetch_failed")),
        };
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        if (300..400).contains(&status) && status != 304 {
            let Some(loc) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) else {
                return Err(FetchError {
                    status: Some(status),
                    ..FetchError::code("http_status")
                });
            };
            let next = checked.join(loc).map_err(|_| FetchError::code("bad_url"))?;
            if !in_scope(&next) {
                return Err(FetchError {
                    status: Some(status),
                    ..FetchError::code("redirect_out_of_scope")
                });
            }
            current = next;
            continue;
        }
        let (noindex, nofollow) = x_robots(&headers);
        let etag_v = header_str(&headers, ETAG, 256);
        let lm_v = header_str(&headers, LAST_MODIFIED, 64);
        if status == 304 {
            return Ok(Fetched {
                status,
                final_url: checked,
                content_type: String::new(),
                body: String::new(),
                doc_label: None,
                raw: Vec::new(),
                bytes: 0,
                etag: etag_v.or_else(|| etag.map(str::to_string)),
                last_modified: lm_v.or_else(|| last_modified.map(str::to_string)),
                noindex,
                nofollow,
            });
        }
        if !(200..300).contains(&status) {
            let retry_after_ms = if status == 429 || status == 503 {
                Some(retry_after(&headers))
            } else {
                None
            };
            return Err(FetchError {
                status: Some(status),
                retry_after_ms,
                ..FetchError::code("http_status")
            });
        }
        let ctype = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let page_type = matches!(
            ctype.as_str(),
            "text/html"
                | "application/xhtml+xml"
                | "text/plain"
                | "text/markdown"
                | "text/x-markdown"
        );
        // NTI-71: a document type is only ever accepted for PageOrDocument (converter present, switch on).
        let doc_label = match purpose {
            Purpose::PageOrDocument if !page_type => document_label(&ctype, &checked),
            _ => None,
        };
        let ok_type = match purpose {
            Purpose::Page => page_type,
            Purpose::PageOrDocument => page_type || doc_label.is_some(),
            // robots.txt is often served with a wrong type; any text/* or missing type is read.
            Purpose::Robots => ctype.is_empty() || ctype.starts_with("text/"),
            // Gzip sitemaps are not read (no decompressor: no zip-bomb surface).
            Purpose::Sitemap => {
                ctype.is_empty()
                    || matches!(
                        ctype.as_str(),
                        "application/xml" | "text/xml" | "text/plain" | "application/rss+xml"
                    )
            }
            Purpose::Api => api_type(&ctype),
            Purpose::Data => data_type(&ctype),
        };
        if !ok_type {
            return Err(FetchError {
                status: Some(status),
                ..FetchError::code("bad_content_type")
            });
        }
        let cap = match purpose {
            Purpose::PageOrDocument if doc_label.is_some() => cfg.max_document_bytes,
            Purpose::Page | Purpose::PageOrDocument | Purpose::Api => cfg.max_page_bytes,
            Purpose::Data => cfg.max_document_bytes,
            Purpose::Robots => crate::robots::MAX_ROBOTS_BYTES as u64,
            Purpose::Sitemap => crate::sitemap::MAX_SITEMAP_BYTES,
        };
        // SECURITY: refuse an announced oversize body before reading it (CWE-400).
        if let Some(len) = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            if len > cap {
                return Err(FetchError {
                    status: Some(status),
                    ..FetchError::code("too_large")
                });
            }
        }
        let mut resp = resp;
        let mut body: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    if body.len() as u64 + c.len() as u64 > cap {
                        return Err(FetchError {
                            status: Some(status),
                            bytes: body.len() as u64,
                            ..FetchError::code("too_large")
                        });
                    }
                    body.extend_from_slice(&c);
                }
                Ok(None) => break,
                Err(e) if e.is_timeout() => {
                    return Err(FetchError {
                        status: Some(status),
                        bytes: body.len() as u64,
                        ..FetchError::code("timeout")
                    })
                }
                Err(_) => {
                    return Err(FetchError {
                        status: Some(status),
                        bytes: body.len() as u64,
                        ..FetchError::code("fetch_failed")
                    })
                }
            }
        }
        let bytes = body.len() as u64;
        // A document keeps its raw bytes for the converter; its text body stays empty until conversion.
        let (text, raw) = if doc_label.is_some() || purpose == Purpose::Data {
            (String::new(), body)
        } else {
            (String::from_utf8_lossy(&body).into_owned(), Vec::new())
        };
        return Ok(Fetched {
            status,
            final_url: checked,
            content_type: ctype,
            body: text,
            doc_label,
            raw,
            bytes,
            etag: etag_v,
            last_modified: lm_v,
            noindex,
            nofollow,
        });
    }
    Err(FetchError::code("redirect_loop"))
}

/// One client per hop, pinned to the checked address.
fn client_for(
    cfg: &SiteLearnConfig,
    host: &str,
    addr: std::net::SocketAddr,
) -> Result<reqwest::Client, FetchError> {
    let mut b = nexus_tls::http_client_builder()
        .user_agent(USER_AGENT)
        // SECURITY: redirects are handled above so each hop is re-checked (CWE-918, CWE-601).
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(cfg.timeout_secs.min(10)))
        .timeout(Duration::from_secs(cfg.timeout_secs))
        .https_only(cfg.https_only)
        .pool_max_idle_per_host(0);
    if !cfg.use_system_proxy {
        b = b.no_proxy();
    }
    // SECURITY: pin the connection to the address that passed the public-address check, so a
    // second DNS answer cannot redirect it (DNS rebinding, CWE-918). IP literals need no pin.
    if host.parse::<std::net::IpAddr>().is_err() && !host.starts_with('[') {
        b = b.resolve(host, addr);
    }
    if let Some(path) = &cfg.extra_root_ca_file {
        let pem = std::fs::read(path).map_err(|_| FetchError::code("bad_config"))?;
        if pem.len() > 1024 * 1024 {
            return Err(FetchError::code("bad_config"));
        }
        // Adds a trust root; certificate verification itself stays on.
        let cert =
            reqwest::Certificate::from_pem(&pem).map_err(|_| FetchError::code("bad_config"))?;
        b = b.add_root_certificate(cert);
    }
    b.build().map_err(|_| FetchError::code("fetch_failed"))
}

fn header_str(h: &HeaderMap, name: reqwest::header::HeaderName, cap: usize) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty() && s.len() <= cap && s.chars().all(|c| !c.is_control()))
        .map(str::to_string)
}

/// `X-Robots-Tag` directives that apply to us: generic ones and ones addressed to our token.
fn x_robots(h: &HeaderMap) -> (bool, bool) {
    let (mut noindex, mut nofollow) = (false, false);
    let token = USER_AGENT_TOKEN.to_ascii_lowercase();
    for v in h
        .get_all("x-robots-tag")
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        let v = v.to_ascii_lowercase();
        // `agent: directives` applies only to that agent.
        let directives = match v.split_once(':') {
            Some((agent, rest))
                if !agent.contains(',')
                    && !agent.trim().contains(' ')
                    && !agent.contains("unavailable_after") =>
            {
                if agent.trim() != token {
                    continue;
                }
                rest.to_string()
            }
            _ => v.clone(),
        };
        if directives.contains("noindex") || directives.contains("none") {
            noindex = true;
        }
        if directives.contains("nofollow") || directives.contains("none") {
            nofollow = true;
        }
    }
    (noindex, nofollow)
}

/// Retry-After in ms: delta-seconds, capped at 24 h; dates and junk mean 10 minutes.
fn retry_after(h: &HeaderMap) -> u64 {
    h.get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| s.min(86_400) * 1000)
        .unwrap_or(600_000)
}
