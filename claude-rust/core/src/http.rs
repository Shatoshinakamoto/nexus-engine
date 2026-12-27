//! File: claude-rust/core/src/http.rs
//!
//! Purpose: the app's HTTP client for the local NEXUS services (proxy, runtime, gateway, Ollama). Every request
//! goes to 127.0.0.1 on a port from the validated config, with a timeout and a cap on the reply size; it also
//! maps transport failures and service error replies onto the bridge's error codes. Port of claude-electron
//! `src/main/http.ts` (same checks and messages).
//! Inputs: method, path and JSON body built by the endpoint table (crate::endpoints); replies from local services
//!         (trusted programs, but replies are still bounded and parsed defensively).
//! Outputs: HttpReply values or a BridgeError; for streams, an open response read chunk by chunk.
//! Security:
//!  - The host is fixed to 127.0.0.1 and never taken from the window or a reply (CWE-918 SSRF, NIST SC-7).
//!  - Paths must start with "/" and contain no whitespace, control characters or "#", and are sent exactly as
//!    built (no URL parser resolves "." or ".." segments), so nothing can be smuggled into the request line or
//!    turned into another route (CWE-113, CWE-74, CWE-22).
//!  - Redirects are not followed (this client has no redirect logic), so a service cannot bounce a request
//!    elsewhere (CWE-601). No proxy settings are read: loopback traffic never leaves the machine (CWE-668).
//!  - Request bodies are checked for nesting depth and size before sending; replies are cut off at a cap and
//!    abort on timeout (CWE-400, CWE-674). One connection per request, closed afterwards (no shared pool).
//!
//! Dependencies: hyper 1 (HTTP/1.1 client connection), hyper-util (tokio adapter), http-body-util, tokio.

use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    HeaderName, HeaderValue, ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST,
};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at, Instant};

use crate::errors::{clean_upstream, BridgeError, ErrorCode};
use crate::js::{is_js_whitespace, js_round, to_js_json, utf16_len, utf16_prefix};
use crate::limits::{CALL_TIMEOUT_MS, MAX_BODY_BYTES, MAX_BODY_DEPTH, MAX_REPLY_BYTES};

/// The only host this client talks to.
pub const LOOPBACK: &str = "127.0.0.1";

/// One request to a local service.
#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub port: u16,
    /// "GET" | "POST" | "DELETE".
    pub method: &'static str,
    pub path: String,
    /// Serialised as JSON when present.
    pub body: Option<Value>,
    pub timeout: Duration,
    /// Cap on the reply body.
    pub max_bytes: usize,
    /// Cap on the request body (256 KiB; chat requests may be up to 2 MiB).
    pub body_max_bytes: usize,
    /// Extra request headers set by the app (never by the window), e.g. the gateway token.
    pub headers: Vec<(String, String)>,
    /// A non-JSON body with its content type (for example a checked WAV recording for speech-to-text, DEV-29),
    /// used instead of `body`; capped by `body_max_bytes` like a JSON body.
    pub raw: Option<(&'static str, Vec<u8>)>,
    /// When set, a 2xx reply body is returned base64-encoded in `HttpReply.text` (binary audio for read aloud,
    /// DEV-29b); other replies stay text so their error JSON can be read.
    pub binary_reply: bool,
}

impl HttpRequest {
    /// A request with the default timeout and reply cap.
    pub fn new(
        port: u16,
        method: &'static str,
        path: impl Into<String>,
        body: Option<Value>,
    ) -> Self {
        HttpRequest {
            port,
            method,
            path: path.into(),
            body,
            timeout: Duration::from_millis(CALL_TIMEOUT_MS),
            max_bytes: MAX_REPLY_BYTES,
            body_max_bytes: MAX_BODY_BYTES,
            headers: vec![],
            raw: None,
            binary_reply: false,
        }
    }
}

/// A complete reply.
#[derive(Clone, Debug, PartialEq)]
pub struct HttpReply {
    pub status: u16,
    /// Header names in lower case, in the order received.
    pub headers: Vec<(String, String)>,
    pub content_type: String,
    pub text: String,
}

/// Depth of nested arrays/objects in a JSON value (iterative, so a deep value cannot overflow the stack).
pub fn json_depth(value: &Value, limit: usize) -> usize {
    let mut max = 0;
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((v, d)) = stack.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match v {
            Value::Array(a) => Box::new(a.iter()),
            Value::Object(o) => Box::new(o.values()),
            _ => continue,
        };
        let depth = d + 1;
        max = max.max(depth);
        if max >= limit {
            return max;
        }
        stack.extend(children.map(|c| (c, depth)));
    }
    max
}

/// Serialises a request body after checking depth and size.
/// @throws BridgeError E_TOO_LARGE.
pub fn encode_body(body: &Value, max_bytes: usize) -> Result<String, BridgeError> {
    if json_depth(body, MAX_BODY_DEPTH + 1) > MAX_BODY_DEPTH {
        return Err(BridgeError::new(
            ErrorCode::TooLarge,
            format!("The request nests deeper than {MAX_BODY_DEPTH} levels."),
        ));
    }
    let text = to_js_json(body);
    if text.len() > max_bytes {
        let kib = js_round(max_bytes as f64 / 1024.0);
        return Err(BridgeError::new(
            ErrorCode::TooLarge,
            format!("The request is larger than {kib} KiB."),
        ));
    }
    Ok(text)
}

/// `^/[^\s#\u0000-\u001f\u007f]*$` and at most 4,096 UTF-16 units.
fn path_ok(path: &str) -> bool {
    path.starts_with('/')
        && utf16_len(path) <= 4096
        && !path
            .chars()
            .any(|c| is_js_whitespace(c) || c == '#' || (c as u32) < 0x20 || c == '\u{7f}')
}

fn check_target(port: u16, path: &str) -> Result<(), BridgeError> {
    if port == 0 {
        return Err(BridgeError::new(
            ErrorCode::Internal,
            "Invalid service port.",
        ));
    }
    // SECURITY: nothing but a plain origin-form path reaches the request line (CWE-113, CWE-74).
    if !path_ok(path) {
        return Err(BridgeError::bad_request("Invalid request path."));
    }
    Ok(())
}

fn unavailable(port: u16) -> BridgeError {
    BridgeError::new(
        ErrorCode::Unavailable,
        format!("Nothing answers at http://{LOOPBACK}:{port}. Start the service first."),
    )
}

fn timed_out() -> BridgeError {
    BridgeError::new(ErrorCode::Timeout, "The service did not answer in time.")
}

/// Maps a socket or protocol error onto a bridge code with plain-English text.
fn map_transport_error(error: &(dyn std::error::Error + 'static), port: u16) -> BridgeError {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = cause {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return match io.kind() {
                std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::HostUnreachable => unavailable(port),
                std::io::ErrorKind::TimedOut => timed_out(),
                _ => BridgeError::new(ErrorCode::Upstream, "The connection to the service failed."),
            };
        }
        cause = e.source();
    }
    BridgeError::new(ErrorCode::Upstream, "The connection to the service failed.")
}

/// An open response: status and headers received, body read with [`OpenResponse::next_chunk`].
pub struct OpenResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub content_type: String,
    body: Incoming,
    /// Drives the connection; aborted when the response is dropped, which closes the socket.
    conn: JoinHandle<()>,
}

impl Drop for OpenResponse {
    fn drop(&mut self) {
        self.conn.abort();
    }
}

impl OpenResponse {
    /// The next body chunk, or None at the end.
    /// @throws BridgeError E_UPSTREAM when the connection breaks off.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, BridgeError> {
        loop {
            match self.body.frame().await {
                None => return Ok(None),
                Some(Err(_)) => {
                    return Err(BridgeError::new(
                        ErrorCode::Upstream,
                        "The connection to the service broke off during its answer.",
                    ))
                }
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            return Ok(Some(data));
                        }
                    }
                    // Trailers and empty frames are skipped.
                }
            }
        }
    }
}

/// Opens a request and returns once the status line and headers arrived, within `req.timeout`.
/// @throws BridgeError E_BAD_REQUEST (path), E_TOO_LARGE (body), E_UNAVAILABLE, E_TIMEOUT or E_UPSTREAM.
pub async fn open_request(req: &HttpRequest) -> Result<OpenResponse, BridgeError> {
    check_target(req.port, &req.path)?;
    let (payload, content_type) = match (&req.raw, &req.body) {
        (Some((ct, bytes)), _) => {
            // SECURITY: the same size cap as a JSON body (CWE-400).
            if bytes.len() > req.body_max_bytes {
                return Err(BridgeError::new(ErrorCode::TooLarge, "The request is too large."));
            }
            (Some(bytes.clone()), *ct)
        }
        (None, Some(b)) => (Some(encode_body(b, req.body_max_bytes)?.into_bytes()), "application/json"),
        (None, None) => (None, "application/json"),
    };
    let method = Method::from_bytes(req.method.as_bytes()).map_err(|_| BridgeError::internal())?;
    let mut builder = Request::builder()
        .method(method)
        .uri(req.path.as_str())
        .header(HOST, format!("{LOOPBACK}:{}", req.port))
        .header(ACCEPT, "application/json, application/x-ndjson, text/plain")
        // One connection per request, as Node's `agent: false` does.
        .header(CONNECTION, "close");
    if let Some(p) = &payload {
        builder = builder
            .header(CONTENT_TYPE, content_type)
            .header(CONTENT_LENGTH, p.len());
    }
    for (k, v) in &req.headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) else {
            return Err(BridgeError::internal());
        };
        builder = builder.header(name, value);
    }
    // The path was checked above; a URI the HTTP library still refuses (non-ASCII text) is a bad path too.
    let request = builder
        .body(Full::new(Bytes::from(payload.unwrap_or_default())))
        .map_err(|_| BridgeError::bad_request("Invalid request path."))?;

    let port = req.port;
    let opened = timeout(req.timeout, async move {
        // SECURITY: the address is the fixed loopback host and the configured port only (CWE-918).
        let stream = TcpStream::connect((LOOPBACK, port))
            .await
            .map_err(|e| map_transport_error(&e, port))?;
        let _ = stream.set_nodelay(true);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| map_transport_error(&e, port))?;
        let conn = tokio::spawn(async move {
            let _ = conn.await;
        });
        match sender.send_request(request).await {
            Ok(res) => Ok((res, conn)),
            Err(e) => {
                conn.abort();
                Err(map_transport_error(&e, port))
            }
        }
    })
    .await;
    let (res, conn) = match opened {
        Err(_) => return Err(timed_out()),
        Ok(r) => r?,
    };
    let status = res.status().as_u16();
    let headers: Vec<(String, String)> = res
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_string(), v.to_string()))
        })
        .collect();
    let content_type = res
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    Ok(OpenResponse {
        status,
        headers,
        content_type,
        body: res.into_body(),
        conn,
    })
}

/// Sends a request and reads the whole reply (bounded in size and time).
pub async fn request(req: &HttpRequest) -> Result<HttpReply, BridgeError> {
    let mut res = open_request(req).await?;
    let deadline = Instant::now() + req.timeout;
    let mut body: Vec<u8> = Vec::new();
    loop {
        let chunk = match timeout_at(deadline, res.next_chunk()).await {
            Err(_) => {
                return Err(BridgeError::new(
                    ErrorCode::Timeout,
                    "The service did not finish its answer in time.",
                ))
            }
            Ok(c) => c?,
        };
        let Some(chunk) = chunk else { break };
        // SECURITY: stop reading once the cap is passed instead of buffering an unbounded reply (CWE-400).
        if body.len() + chunk.len() > req.max_bytes {
            let mib = js_round(req.max_bytes as f64 / (1024.0 * 1024.0));
            return Err(BridgeError::new(
                ErrorCode::TooLarge,
                format!("The service's answer is larger than {mib} MiB."),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(HttpReply {
        status: res.status,
        headers: std::mem::take(&mut res.headers),
        content_type: std::mem::take(&mut res.content_type),
        text: if req.binary_reply && (200..300).contains(&res.status) {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(&body)
        } else {
            String::from_utf8_lossy(&body).into_owned()
        },
    })
}

/// Turns a non-2xx reply into a BridgeError with a short message (plan section 4.6).
pub fn reply_error(reply: &HttpReply) -> BridgeError {
    let message = if reply.content_type.to_ascii_lowercase().contains("json") {
        serde_json::from_str::<Value>(&reply.text)
            .ok()
            .map(|v| error_message(&v))
            .unwrap_or_default()
    } else {
        reply.text.clone()
    };
    let cleaned = clean_upstream(&message);
    let text = if cleaned.is_empty() {
        format!("The service answered with status {}.", reply.status)
    } else {
        cleaned
    };
    let code = match reply.status {
        422 => ErrorCode::BadRequest,
        404 => {
            return BridgeError::with_status(
                ErrorCode::Unavailable,
                format!("{text} (this version of the service may not have that feature)"),
                404,
            )
        }
        413 => ErrorCode::TooLarge,
        408 | 504 => ErrorCode::Timeout,
        _ => ErrorCode::Upstream,
    };
    BridgeError::with_status(code, text, reply.status)
}

/// The error text of a JSON error body: `error` (string or `{message}`), else `message`, else `detail`.
fn error_message(v: &Value) -> String {
    if let Some(Value::String(e)) = v.get("error") {
        return e.clone();
    }
    if let Some(m) = v
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
    {
        return m.to_string();
    }
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    s("message").or_else(|| s("detail")).unwrap_or_default()
}

/// Parses a 2xx reply: an empty body becomes null, JSON is parsed, other text is returned as a string.
/// @throws BridgeError E_UPSTREAM for a reply that claims to be JSON and is not.
pub fn reply_data(reply: &HttpReply) -> Result<Value, BridgeError> {
    if reply.text.is_empty() {
        return Ok(Value::Null);
    }
    let looks_json = reply
        .text
        .trim_start_matches(is_js_whitespace)
        .starts_with(['[', '{']);
    if reply.content_type.to_ascii_lowercase().contains("json") || looks_json {
        return serde_json::from_str(&reply.text).map_err(|_| {
            BridgeError::new(
                ErrorCode::Upstream,
                "The service sent an answer that is not valid JSON.",
            )
        });
    }
    Ok(Value::String(reply.text.clone()))
}

/// File kinds a stored output may have (what `GET /v1/nexus/production/outputs/:id` sends).
const FILE_TYPES: [&str; 4] = ["image/png", "image/gif", "audio/wav", "text/plain"];

/// A 2xx reply to a request with `binary_reply` as `{media_type, base64}` for the window (LTX-D2).
///
/// # Errors
/// `E_UPSTREAM` for a file kind that is not on the list.
///
/// # Security
/// The kind comes from a fixed list, never from the service's own words, so a reply that calls itself HTML or SVG
/// cannot reach the window as a file (CWE-79). The window checks the first bytes again.
pub fn reply_file(reply: &HttpReply) -> Result<Value, BridgeError> {
    let sent = reply.content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match FILE_TYPES.iter().find(|t| **t == sent) {
        Some(kind) => Ok(serde_json::json!({ "media_type": kind, "base64": reply.text })),
        None => Err(BridgeError::new(ErrorCode::Upstream, "The service sent a kind of file this window does not show.")),
    }
}

/// Result of a health probe.
#[derive(Clone, Debug, PartialEq)]
pub struct Probe {
    pub ok: bool,
    pub body: Value,
}

/// True when something answers 2xx on `GET <path>` of the port within `timeout` (default 2 s, 64 KiB).
pub async fn probe_health(port: u16, path: &str, wait: Duration) -> Probe {
    let mut req = HttpRequest::new(port, "GET", path, None);
    req.timeout = wait;
    req.max_bytes = 64 * 1024;
    match request(&req).await {
        Ok(reply) if (200..300).contains(&reply.status) => {
            let body = serde_json::from_str(&reply.text)
                .unwrap_or_else(|_| Value::String(utf16_prefix(&reply.text, 200)));
            Probe { ok: true, body }
        }
        _ => Probe {
            ok: false,
            body: Value::Null,
        },
    }
}

#[cfg(test)]
pub(crate) mod testserver {
    //! A tiny loopback HTTP server for tests: answers each connection with a canned reply.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Starts a server; `reply(request_head)` returns the raw bytes to send (status line, headers, body).
    pub async fn serve<F>(reply: F) -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>)
    where
        F: Fn(&str) -> Vec<Vec<u8>> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let reply = std::sync::Arc::new(reply);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let reply = reply.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let mut got = Vec::new();
                    // Read the head and any body that came with it.
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        got.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&got).to_string();
                        if n == 0 || text.contains("\r\n\r\n") {
                            if let Some(i) = text.find("\r\n\r\n") {
                                let head = &text[..i];
                                let len = head
                                    .lines()
                                    .find_map(|l| {
                                        l.to_ascii_lowercase()
                                            .strip_prefix("content-length: ")
                                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                    })
                                    .unwrap_or(0);
                                if got.len() < i + 4 + len && n != 0 {
                                    continue;
                                }
                            }
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&got).to_string();
                    let _ = tx.send(text.clone());
                    for part in reply(&text) {
                        if sock.write_all(&part).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });
        (port, rx)
    }

    /// A complete HTTP/1.1 reply with a content length.
    pub fn reply(status: &str, content_type: &str, body: &str) -> Vec<Vec<u8>> {
        vec![format!("HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nx-nexus-tokens-saved: 5\r\nconnection: close\r\n\r\n{body}", body.len()).into_bytes()]
    }
}

#[cfg(test)]
mod tests {
    use super::testserver::{reply, serve};
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn sends_exact_paths_and_maps_replies() {
        let (port, mut seen) = serve(|head| {
            if head.starts_with("GET /missing") {
                reply(
                    "404 Not Found",
                    "application/json",
                    "{\"error\":{\"message\":\"no route\"}}",
                )
            } else if head.starts_with("POST") {
                reply("200 OK", "application/json", "{\"ok\":true}")
            } else {
                reply("200 OK", "text/plain", "hello")
            }
        })
        .await;
        // Dot segments are sent as they are, never resolved into another route.
        let r = request(&HttpRequest::new(port, "GET", "/nexus/tools/..", None))
            .await
            .unwrap();
        assert_eq!((r.status, r.text.as_str()), (200, "hello"));
        assert!(seen
            .recv()
            .await
            .unwrap()
            .starts_with("GET /nexus/tools/.. HTTP/1.1\r\n"));
        let r = request(&HttpRequest::new(
            port,
            "POST",
            "/api/x",
            Some(json!({"a": 1})),
        ))
        .await
        .unwrap();
        assert_eq!(reply_data(&r).unwrap(), json!({"ok": true}));
        let head = seen.recv().await.unwrap();
        assert!(
            head.contains("content-type: application/json") && head.ends_with("{\"a\":1}"),
            "{head}"
        );
        let r = request(&HttpRequest::new(port, "GET", "/missing", None))
            .await
            .unwrap();
        let e = reply_error(&r);
        assert_eq!(
            (e.code, e.message.as_str()),
            (
                ErrorCode::Unavailable,
                "no route (this version of the service may not have that feature)"
            )
        );
        // Bad paths never reach the network.
        for bad in ["nexus", "/a b", "/a#b", "/a\nb"] {
            assert_eq!(
                request(&HttpRequest::new(port, "GET", bad, None))
                    .await
                    .unwrap_err()
                    .message,
                "Invalid request path."
            );
        }
    }

    /// Raw bodies (dictation WAV) go out with their own content type and length,
    /// and are refused before any network use when over `body_max_bytes`.
    #[tokio::test]
    async fn sends_raw_bodies_with_their_type_and_caps_them() {
        let (port, mut seen) = serve(|_| reply("200 OK", "application/json", "{\"text\":\"hi\"}")).await;
        let mut req = HttpRequest::new(port, "POST", "/v1/audio/transcriptions", None);
        req.raw = Some(("audio/wav", b"RIFFabcd".to_vec()));
        let r = request(&req).await.unwrap();
        assert_eq!(r.status, 200);
        let head = seen.recv().await.unwrap();
        assert!(head.contains("content-type: audio/wav"), "{head}");
        assert!(head.to_ascii_lowercase().contains("content-length: 8"), "{head}");
        assert!(head.ends_with("RIFFabcd"), "{head}");
        // SECURITY: the cap is checked before connecting (CWE-400).
        req.body_max_bytes = 4;
        assert_eq!(request(&req).await.unwrap_err().code, ErrorCode::TooLarge);
    }

    #[tokio::test]
    async fn caps_replies_and_reports_closed_ports() {
        let (port, _) = serve(|_| reply("200 OK", "text/plain", &"x".repeat(5000))).await;
        let mut req = HttpRequest::new(port, "GET", "/big", None);
        req.max_bytes = 1024 * 1024 / 512; // 2 KiB, shown as "0 MiB" by the rounding the TypeScript code uses
        assert_eq!(request(&req).await.unwrap_err().code, ErrorCode::TooLarge);
        // A port with nothing listening.
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let e = request(&HttpRequest::new(free, "GET", "/health", None))
            .await
            .unwrap_err();
        assert_eq!(
            e.message,
            format!("Nothing answers at http://127.0.0.1:{free}. Start the service first.")
        );
        assert!(
            !probe_health(free, "/health", Duration::from_millis(500))
                .await
                .ok
        );
    }

    #[test]
    fn body_checks() {
        let mut deep = json!(1);
        for _ in 0..40 {
            deep = json!([deep]);
        }
        assert_eq!(
            encode_body(&deep, MAX_BODY_BYTES).unwrap_err().message,
            "The request nests deeper than 32 levels."
        );
        assert_eq!(
            encode_body(&json!("x".repeat(300 * 1024)), MAX_BODY_BYTES)
                .unwrap_err()
                .message,
            "The request is larger than 256 KiB."
        );
        assert_eq!(json_depth(&json!({"a": [1, {"b": 2}]}), 99), 3);
    }
}
