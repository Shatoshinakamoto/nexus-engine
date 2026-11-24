// =============================================================================
// File: deprecated/desktop-rust/src/proxy_client.rs
// Purpose: Pure-std loopback HTTP/1.1 client for nexus-proxy without extra
//          crate dependencies. Captures `x-nexus-*` telemetry headers per call.
// Security:
//   - CWE-918 (SSRF): Strictly allows loopback hosts (`127.0.0.1`,
//     `localhost`, `[::1]`) unless `allow_remote` is explicitly enabled.
//   - CWE-400: Bounded socket read/write timeouts and 8 MiB response ceiling.
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyResponse {
    pub status: u16,
    pub data: Value,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct LoopbackEndpoint {
    pub host: String,
    pub port: u16,
}

pub fn parse_loopback_base_url(base_url: &str, allow_remote: bool) -> Result<LoopbackEndpoint, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("Only http:// URLs supported by native loopback client: {base_url}"))?;
    if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(format!("Base URL must be bare origin without credentials/path: {base_url}"));
    }
    let (host, port) = if let Some(after_bracket) = rest.strip_prefix('[') {
        let (ipv6, rem) = after_bracket
            .split_once(']')
            .ok_or_else(|| format!("Invalid IPv6 host in {base_url}"))?;
        let port = rem
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|&p| p >= 1)
            .ok_or_else(|| format!("Invalid port in {base_url}"))?;
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p_str)) = rest.split_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| format!("Invalid port in {base_url}"))?;
        (h.to_ascii_lowercase(), port)
    } else {
        (rest.to_ascii_lowercase(), 80u16)
    };

    if !allow_remote && !matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return Err(format!("Refusing non-loopback proxy host: {host}"));
    }
    Ok(LoopbackEndpoint { host, port })
}

pub struct ProxyClient {
    endpoint: LoopbackEndpoint,
    timeout: Duration,
}

impl ProxyClient {
    pub fn new(base_url: &str, timeout_ms: u64, allow_remote: bool) -> Result<Self, String> {
        let endpoint = parse_loopback_base_url(base_url, allow_remote)?;
        Ok(Self {
            endpoint,
            timeout: Duration::from_millis(timeout_ms.clamp(100, 120_000)),
        })
    }

    pub fn call_action(&self, action: &str, body: Option<&Value>) -> Result<ProxyResponse, String> {
        let (method, path, payload) = match action {
            "health" => ("GET", "/health".to_string(), None),
            "stateSummary" => ("GET", "/nexus/state/summary".to_string(), None),
            "stateDetails" => ("GET", "/nexus/state/details".to_string(), None),
            "statePrune" => ("POST", "/nexus/state/prune".to_string(), Some(body.cloned().unwrap_or_else(|| json!({})))),
            "memoriesList" => ("GET", "/nexus/memories?limit=50".to_string(), None),
            "memoriesUpsert" => ("POST", "/nexus/memories".to_string(), body.cloned()),
            "memoriesDelete" => ("POST", "/nexus/memories/delete".to_string(), body.cloned()),
            "failuresList" => ("GET", "/nexus/failures".to_string(), None),
            "failuresClear" => ("POST", "/nexus/failures/clear".to_string(), Some(body.cloned().unwrap_or_else(|| json!({})))),
            "toolsList" => ("GET", "/nexus/tools".to_string(), None),
            "ps" => ("GET", "/api/ps".to_string(), None),
            "openaiModels" => ("GET", "/v1/models".to_string(), None),
            "tags" => ("GET", "/api/tags".to_string(), None),
            "airlockIngest" => ("POST", "/nexus/airlock/ingest".to_string(), body.cloned()),
            "executeTool" => ("POST", "/nexus/tools/execute".to_string(), body.cloned()),
            "configGet" => ("GET", "/nexus/config".to_string(), None),
            "configPost" => ("POST", "/nexus/config".to_string(), body.cloned()),
            "configReset" => ("POST", "/nexus/config/reset".to_string(), Some(body.cloned().unwrap_or_else(|| json!({})))),
            "chat" => ("POST", "/api/chat".to_string(), body.cloned()),
            "generate" => ("POST", "/api/generate".to_string(), body.cloned()),
            other => return Err(format!("Blocked proxy action: {other}")),
        };
        self.request(method, &path, payload.as_ref())
    }

    pub fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<ProxyResponse, String> {
        if !path.starts_with('/') {
            return Err("Proxy path must start with '/'".to_string());
        }
        let host_connect = self.endpoint.host.trim_matches(|c| c == '[' || c == ']');
        let mut stream = TcpStream::connect((host_connect, self.endpoint.port))
            .map_err(|e| format!("Cannot reach nexus-proxy at {}:{}: {e}", self.endpoint.host, self.endpoint.port))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v).map_err(|e| e.to_string())?,
            None => Vec::new(),
        };

        let mut req_text = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept: application/json\r\n",
            self.endpoint.host, self.endpoint.port
        );
        if body.is_some() {
            req_text.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_bytes.len()
            ));
        }
        let mut wire = Vec::with_capacity(req_text.len() + 2 + body_bytes.len());
        wire.extend_from_slice(req_text.as_bytes());
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(&body_bytes);

        stream
            .write_all(&wire)
            .and_then(|_| stream.flush())
            .map_err(|e| format!("Write failed: {e}"))?;

        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > MAX_RESPONSE_BYTES {
                        return Err("Proxy response exceeded 8 MiB limit".to_string());
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(e) => return Err(format!("Read failed: {e}")),
            }
        }

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "Malformed HTTP response from proxy".to_string())?;
        let head_str = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("Invalid HTTP status line: {status_line}"))?;

        let mut nexus_headers = HashMap::new();
        let mut is_chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
                if key.starts_with("x-nexus-") {
                    nexus_headers.insert(key, val);
                }
            }
        }

        let body_slice = &raw[header_end + 4..];
        let decoded = if is_chunked {
            decode_chunked(body_slice)?
        } else {
            body_slice.to_vec()
        };
        let text = String::from_utf8_lossy(&decoded);
        let data = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text.to_string() }))
        };

        if !(200..300).contains(&status) {
            let msg = data
                .get("error")
                .or_else(|| data.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("Proxy error");
            return Err(format!("HTTP {status}: {msg}"));
        }

        Ok(ProxyResponse {
            status,
            data,
            headers: nexus_headers,
        })
    }
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_hex = String::from_utf8_lossy(&input[..pos]);
        let size_str = size_hex.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| "Invalid HTTP chunk size".to_string())?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            return Err("Truncated HTTP chunk".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn enforces_loopback_allowlist() {
        assert!(parse_loopback_base_url("http://127.0.0.1:11435", false).is_ok());
        assert!(parse_loopback_base_url("http://localhost:11435", false).is_ok());
        assert!(parse_loopback_base_url("http://[::1]:11435", false).is_ok());
        assert!(parse_loopback_base_url("http://evil.example:11435", false).is_err());
        assert!(parse_loopback_base_url("http://user:pass@127.0.0.1:11435", false).is_err());
    }

    fn read_http_request(sock: &mut std::net::TcpStream) -> String {
        let mut req_bytes = Vec::new();
        let mut buf = [0u8; 2048];
        let mut expected_total: Option<usize> = None;
        loop {
            let n = sock.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            req_bytes.extend_from_slice(&buf[..n]);
            if expected_total.is_none() {
                if let Some(hdr_end) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&req_bytes[..hdr_end]);
                    let content_len = head
                        .split("\r\n")
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    expected_total = Some(hdr_end + 4 + content_len);
                }
            }
            if let Some(total) = expected_total {
                if req_bytes.len() >= total {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&req_bytes).into_owned()
    }

    #[test]
    fn performs_loopback_roundtrip_and_captures_nexus_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = read_http_request(&mut sock);
            let resp_body = r#"{"status":"ok","service":"nexus-proxy"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-nexus-prefix-hash: abcd1234\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Both);
        });

        let client = ProxyClient::new(&format!("http://127.0.0.1:{port}"), 3000, false).unwrap();
        let res = client.call_action("health", None).unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.data["status"], "ok");
        assert_eq!(res.headers.get("x-nexus-prefix-hash").unwrap(), "abcd1234");
        assert!(client.call_action("forbiddenAction", None).is_err());
        handle.join().unwrap();

        // Also confirm configGet and configPost are permitted by call_action allow-list
        let cfg_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg_port = cfg_listener.local_addr().unwrap().port();
        let cfg_handle = thread::spawn(move || {
            let (mut sock, _) = cfg_listener.accept().unwrap();
            let req = read_http_request(&mut sock);
            assert!(req.starts_with("POST /nexus/config "));
            let body = r#"{"status":"updated","token_budget":4096}"#;
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Both);
        });
        let cfg_client = ProxyClient::new(&format!("http://127.0.0.1:{cfg_port}"), 3000, false).unwrap();
        let cfg_res = cfg_client.call_action("configPost", Some(&json!({"token_budget": 4096}))).unwrap();
        assert_eq!(cfg_res.status, 200);
        assert_eq!(cfg_res.data["token_budget"], 4096);
        cfg_handle.join().unwrap();

        // Confirm configReset POST /nexus/config/reset is allowed
        let reset_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let reset_port = reset_listener.local_addr().unwrap().port();
        let reset_handle = thread::spawn(move || {
            let (mut sock, _) = reset_listener.accept().unwrap();
            let req = read_http_request(&mut sock);
            assert!(req.starts_with("POST /nexus/config/reset "));
            let body = r#"{"ok":true,"reset":true}"#;
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Both);
        });
        let reset_client = ProxyClient::new(&format!("http://127.0.0.1:{reset_port}"), 3000, false).unwrap();
        let reset_res = reset_client.call_action("configReset", None).unwrap();
        assert_eq!(reset_res.status, 200);
        assert_eq!(reset_res.data["reset"], true);
        reset_handle.join().unwrap();
    }
}
