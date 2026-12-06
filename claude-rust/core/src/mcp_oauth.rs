//! File: claude-rust/core/src/mcp_oauth.rs
//!
//! Purpose: the pure part of signing in to a remote MCP connector with OAuth 2.1, as the MCP authorization
//! specification describes (owner request 2026-12-06: Claude's connectors in NEXUS Desktop): find the
//! authorization server from the connector (RFC 9728 protected resource metadata), read its metadata (RFC 8414),
//! register the app as a public client (RFC 7591 dynamic registration), and run the authorization code flow with
//! PKCE S256 (RFC 7636) and a loopback redirect on 127.0.0.1 (RFC 8252). Network calls are in `mcp_bridge.rs`.
//! Inputs: metadata documents and token answers from the connector's servers (untrusted); the browser's redirect
//! to the loopback listener (untrusted).
//! Outputs: URLs to call, form bodies, checked token sets.
//!
//! Security controls:
//! - Every endpoint must be https with a host that is not this computer or link-local, no credentials, no
//!   fragment (CWE-918, CWE-319); the authorization server must list PKCE S256 (OAuth 2.1, RFC 7636).
//! - PKCE verifier and `state` come from the OS random generator (getrandom; CWE-330, CWE-338); the state is
//!   compared in constant time (CWE-208) and the redirect must carry it (CSRF, RFC 6749 §10.12).
//! - The `resource` parameter (RFC 8707) names the connector, so tokens are bound to it.
//! - Token answers are checked (bearer type, sizes) before they are stored in the encrypted key store; tokens
//!   never go back to the window or into logs (CWE-522, CWE-532).
//! - The loopback request line is parsed strictly (GET /callback only, 8 KiB cap) (CWE-20, CWE-400).
//!
//! Dependencies: url, sha2, base64, getrandom, serde_json (all already in the crate).

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

/// Longest token or client id kept.
pub const MAX_TOKEN_CHARS: usize = 8192;
/// Largest metadata or token answer read.
pub const MAX_META_BYTES: usize = 256 * 1024;

/// What the app needs to run the flow for one connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthServer {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub scopes: Vec<String>,
}

/// The tokens kept for one connector (stored as JSON in the key store under [`secret_name`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Milliseconds since the epoch; 0 when the server gave no lifetime.
    pub expires_at: u64,
    pub client_id: String,
    pub token_endpoint: String,
    pub resource: String,
}

impl TokenSet {
    pub fn to_json(&self) -> Value {
        json!({
            "access_token": self.access_token, "refresh_token": self.refresh_token, "expires_at": self.expires_at,
            "client_id": self.client_id, "token_endpoint": self.token_endpoint, "resource": self.resource,
        })
    }

    pub fn from_json(v: &Value) -> Option<TokenSet> {
        Some(TokenSet {
            access_token: v.get("access_token")?.as_str()?.to_string(),
            refresh_token: v.get("refresh_token").and_then(Value::as_str).map(str::to_string),
            expires_at: v.get("expires_at").and_then(Value::as_u64).unwrap_or(0),
            client_id: v.get("client_id")?.as_str()?.to_string(),
            token_endpoint: v.get("token_endpoint")?.as_str()?.to_string(),
            resource: v.get("resource")?.as_str()?.to_string(),
        })
    }

    /// True when the token is gone or ends within a minute.
    pub fn stale(&self, now_ms: u64) -> bool {
        self.expires_at != 0 && now_ms + 60_000 >= self.expires_at
    }
}

/// Key-store name of a connector's tokens.
pub fn secret_name(connection_id: &str) -> String {
    format!("mcp-oauth.{connection_id}")
}

/// Checks an endpoint from metadata: https, a host that is not this computer or link-local, no credentials or
/// fragment. Queries are allowed (some authorization endpoints carry fixed parameters).
pub fn check_endpoint(raw: &str) -> Option<String> {
    let u = Url::parse(raw.trim()).ok()?;
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return None;
    }
    let host = u.host_str()?.to_ascii_lowercase();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare == "localhost" || bare.ends_with(".localhost") {
        return None;
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        if !crate::web::is_public_ip(ip) {
            return None;
        }
    }
    Some(u.to_string())
}

/// The `resource_metadata` URL from a `WWW-Authenticate: Bearer resource_metadata="…"` header, if any.
pub fn resource_metadata_from_header(header: &str) -> Option<String> {
    let i = header.find("resource_metadata=")?;
    let rest = &header[i + "resource_metadata=".len()..];
    let v = if let Some(q) = rest.strip_prefix('"') {
        q.split('"').next()?
    } else {
        rest.split([',', ' ']).next()?
    };
    check_endpoint(v)
}

/// Where to look for the protected resource metadata when the header names none: the path-specific well-known
/// address first, then the root one (RFC 9728 §3).
pub fn resource_metadata_candidates(mcp_url: &str) -> Vec<String> {
    let Ok(u) = Url::parse(mcp_url) else { return vec![] };
    let origin = u.origin().ascii_serialization();
    let path = u.path().trim_end_matches('/');
    let mut out = Vec::new();
    if !path.is_empty() {
        out.push(format!("{origin}/.well-known/oauth-protected-resource{path}"));
    }
    out.push(format!("{origin}/.well-known/oauth-protected-resource"));
    out
}

/// The first authorization server and the scopes from protected resource metadata.
pub fn parse_resource_metadata(text: &str) -> Option<(String, Vec<String>)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let issuer = v.get("authorization_servers")?.as_array()?.first()?.as_str()?;
    let issuer = check_endpoint(issuer)?;
    Some((issuer, scopes_of(&v)))
}

fn scopes_of(v: &Value) -> Vec<String> {
    v.get("scopes_supported")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 200 && s.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\'))
                .take(32)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Metadata addresses of an authorization server (RFC 8414 path insertion, then OpenID Connect discovery).
pub fn auth_metadata_candidates(issuer: &str) -> Vec<String> {
    let Ok(u) = Url::parse(issuer) else { return vec![] };
    let origin = u.origin().ascii_serialization();
    let path = u.path().trim_end_matches('/');
    let mut out = vec![format!("{origin}/.well-known/oauth-authorization-server{path}")];
    out.push(format!("{origin}/.well-known/openid-configuration{path}"));
    if !path.is_empty() {
        out.push(format!("{origin}{path}/.well-known/openid-configuration"));
    }
    out
}

/// Reads authorization server metadata; refuses servers without PKCE S256 or with non-https endpoints.
pub fn parse_auth_metadata(text: &str, extra_scopes: &[String]) -> Result<AuthServer, &'static str> {
    let v: Value = serde_json::from_str(text).map_err(|_| "The sign-in server's details could not be read.")?;
    let methods = v.get("code_challenge_methods_supported").and_then(Value::as_array);
    if !methods.is_some_and(|m| m.iter().any(|x| x == "S256")) {
        return Err("The sign-in server does not offer PKCE (S256), so the app does not sign in there.");
    }
    let get = |k: &str| v.get(k).and_then(Value::as_str).and_then(check_endpoint);
    let authorization_endpoint = get("authorization_endpoint").ok_or("The sign-in server has no usable https sign-in address.")?;
    let token_endpoint = get("token_endpoint").ok_or("The sign-in server has no usable https token address.")?;
    let mut scopes = extra_scopes.to_vec();
    if scopes.is_empty() {
        scopes = scopes_of(&v);
    }
    Ok(AuthServer { authorization_endpoint, token_endpoint, registration_endpoint: get("registration_endpoint"), scopes })
}

/// The dynamic client registration body for the loopback redirect.
pub fn registration_body(redirect_uri: &str) -> String {
    json!({
        "client_name": "NEXUS Desktop",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
    .to_string()
}

/// The client id from a registration answer.
pub fn parse_registration(text: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text).ok()?;
    v.get("client_id")?.as_str().filter(|c| !c.is_empty() && c.len() <= MAX_TOKEN_CHARS).map(str::to_string)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A fresh PKCE verifier, its S256 challenge, and a state value (OS randomness).
/// @throws when the OS random generator fails.
pub fn pkce() -> Result<(String, String, String), getrandom::Error> {
    let mut v = [0u8; 32];
    let mut s = [0u8; 16];
    getrandom::fill(&mut v)?;
    getrandom::fill(&mut s)?;
    let verifier = b64(&v);
    Ok((verifier.clone(), challenge(&verifier), b64(&s)))
}

/// The S256 challenge of a verifier.
pub fn challenge(verifier: &str) -> String {
    b64(&Sha256::digest(verifier.as_bytes()))
}

/// The browser address that starts sign-in.
pub fn authorize_url(a: &AuthServer, client_id: &str, redirect_uri: &str, challenge: &str, state: &str, resource: &str) -> Option<String> {
    let mut u = Url::parse(&a.authorization_endpoint).ok()?;
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", state)
            .append_pair("resource", resource);
        if !a.scopes.is_empty() {
            q.append_pair("scope", &a.scopes.join(" "));
        }
    }
    Some(u.to_string())
}

/// A form body (application/x-www-form-urlencoded).
pub fn form(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

/// Checks a token answer and makes the token set to keep. `prev_refresh` stays when a refresh answer has none.
pub fn parse_token(text: &str, now_ms: u64, client_id: &str, token_endpoint: &str, resource: &str, prev_refresh: Option<&str>) -> Result<TokenSet, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "The sign-in server's token answer could not be read.".to_string())?;
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        return Err(format!("Sign-in was refused ({}).", crate::mcp_client::clean_text(e, 60)));
    }
    let access = v.get("access_token").and_then(Value::as_str).filter(|t| !t.is_empty() && t.len() <= MAX_TOKEN_CHARS && t.bytes().all(|b| b.is_ascii_graphic()));
    let Some(access) = access else {
        return Err("The sign-in server sent no usable token.".into());
    };
    let kind = v.get("token_type").and_then(Value::as_str).unwrap_or("Bearer");
    if !kind.eq_ignore_ascii_case("bearer") {
        return Err("The sign-in server sent a token type the app does not use.".into());
    }
    let refresh = v
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|t| t.len() <= MAX_TOKEN_CHARS && t.bytes().all(|b| b.is_ascii_graphic()))
        .or(prev_refresh)
        .map(str::to_string);
    let expires_at = v.get("expires_in").and_then(Value::as_u64).map_or(0, |s| now_ms + s.min(365 * 86_400) * 1000);
    Ok(TokenSet {
        access_token: access.to_string(),
        refresh_token: refresh,
        expires_at,
        client_id: client_id.to_string(),
        token_endpoint: token_endpoint.to_string(),
        resource: resource.to_string(),
    })
}

/// Constant-time comparison of two state values (CWE-208).
pub fn same_state(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Reads the loopback request line `GET /callback?… HTTP/1.1`: returns Ok((code, state)) or Err(reason).
/// Anything else (another path, method, or a missing value) is refused.
pub fn parse_callback(request_head: &str) -> Result<(String, String), String> {
    let line = request_head.lines().next().unwrap_or("");
    let mut it = line.split(' ');
    let (Some("GET"), Some(target)) = (it.next(), it.next()) else {
        return Err("not a sign-in redirect".into());
    };
    let u = Url::parse(&format!("http://127.0.0.1{target}")).map_err(|_| "not a sign-in redirect".to_string())?;
    if u.path() != "/callback" {
        return Err("not a sign-in redirect".into());
    }
    let mut code = None;
    let mut state = None;
    for (k, v) in u.query_pairs() {
        match k.as_ref() {
            "code" if v.len() <= MAX_TOKEN_CHARS => code = Some(v.into_owned()),
            "state" if v.len() <= 256 => state = Some(v.into_owned()),
            "error" => return Err(format!("sign-in was cancelled or refused ({})", crate::mcp_client::clean_text(&v, 60))),
            _ => {}
        }
    }
    match (code, state) {
        (Some(c), Some(s)) => Ok((c, s)),
        _ => Err("the sign-in redirect had no code".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_metadata_addresses() {
        assert_eq!(
            resource_metadata_from_header(r#"Bearer error="invalid_token", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp""#).as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource/mcp")
        );
        assert!(resource_metadata_from_header(r#"Bearer resource_metadata="http://169.254.169.254/x""#).is_none());
        assert_eq!(
            resource_metadata_candidates("https://mcp.example.com/mcp"),
            vec!["https://mcp.example.com/.well-known/oauth-protected-resource/mcp", "https://mcp.example.com/.well-known/oauth-protected-resource"]
        );
        assert_eq!(auth_metadata_candidates("https://auth.example.com")[0], "https://auth.example.com/.well-known/oauth-authorization-server");
        let (iss, scopes) = parse_resource_metadata(r#"{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"],"scopes_supported":["read","write"]}"#).unwrap();
        assert_eq!((iss.as_str(), scopes.len()), ("https://auth.example.com/", 2));
    }

    #[test]
    fn refuses_unsafe_auth_servers() {
        let ok = r#"{"authorization_endpoint":"https://a.example.com/authorize","token_endpoint":"https://a.example.com/token","registration_endpoint":"https://a.example.com/register","code_challenge_methods_supported":["S256"]}"#;
        assert!(parse_auth_metadata(ok, &[]).is_ok());
        assert!(parse_auth_metadata(&ok.replace("S256", "plain"), &[]).is_err());
        assert!(parse_auth_metadata(&ok.replace("https://a.example.com/token", "http://a.example.com/token"), &[]).is_err());
        assert!(parse_auth_metadata(&ok.replace("https://a.example.com/token", "https://127.0.0.1/token"), &[]).is_err());
        assert!(check_endpoint("https://u:p@a.example.com/x").is_none());
        assert!(check_endpoint("https://localhost/x").is_none());
    }

    #[test]
    fn pkce_and_authorize_url() {
        // RFC 7636 appendix B example.
        assert_eq!(challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let (v, c, s) = pkce().unwrap();
        assert_eq!(v.len(), 43);
        assert_eq!(challenge(&v), c);
        assert_eq!(s.len(), 22);
        let a = AuthServer { authorization_endpoint: "https://a.example.com/authorize".into(), token_endpoint: "https://a.example.com/token".into(), registration_endpoint: None, scopes: vec!["read".into()] };
        let u = authorize_url(&a, "cid", "http://127.0.0.1:5000/callback", &c, &s, "https://mcp.example.com/mcp").unwrap();
        assert!(u.contains("code_challenge_method=S256") && u.contains("resource=https%3A%2F%2Fmcp.example.com%2Fmcp") && u.contains("scope=read"));
    }

    #[test]
    fn tokens_and_callback() {
        let t = parse_token(r#"{"access_token":"at1","token_type":"Bearer","expires_in":3600,"refresh_token":"rt1"}"#, 1000, "cid", "https://a.example.com/token", "https://m.example.com/mcp", None).unwrap();
        assert_eq!(t.expires_at, 1000 + 3_600_000);
        assert!(!t.stale(1000) && t.stale(t.expires_at - 30_000));
        assert_eq!(TokenSet::from_json(&t.to_json()).unwrap(), t);
        let r = parse_token(r#"{"access_token":"at2"}"#, 0, "cid", "x", "y", Some("rt1")).unwrap();
        assert_eq!(r.refresh_token.as_deref(), Some("rt1"));
        assert!(parse_token(r#"{"access_token":"a b"}"#, 0, "c", "x", "y", None).is_err());
        assert!(parse_token(r#"{"access_token":"a","token_type":"mac"}"#, 0, "c", "x", "y", None).is_err());
        assert_eq!(parse_callback("GET /callback?code=abc&state=xyz HTTP/1.1\r\nHost: 127.0.0.1").unwrap(), ("abc".into(), "xyz".into()));
        assert!(parse_callback("GET /other?code=a&state=b HTTP/1.1").is_err());
        assert!(parse_callback("POST /callback?code=a&state=b HTTP/1.1").is_err());
        assert!(parse_callback("GET /callback?error=access_denied HTTP/1.1").unwrap_err().contains("access_denied"));
        assert!(same_state("abc", "abc") && !same_state("abc", "abd") && !same_state("abc", "ab"));
    }
}
