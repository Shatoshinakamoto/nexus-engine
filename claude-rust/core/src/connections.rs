//! File: claude-rust/core/src/connections.rs
//!
//! Purpose: the rules of the Connections page (desktop plan P26, phase 8): a short list of P2P-AI gateways and
//! OpenAI-compatible providers the person adds, each with an https address and the name of a key kept in the OS
//! key store (crate::secrets), plus one switch that allows the app to contact them at all. This module validates
//! entries, decides which edits need the person's confirmation, builds the test address and reads the answer; the
//! bridge (crate::bridge) adds the dialogs, the key lookup, the request and the activity log.
//! Inputs: connection fields from the window (untrusted); the provider's `/v1/models` answer (untrusted).
//! Outputs: checked connections, the stored list (shell-only vault slot "connections"), model ids.
//! Trust boundary: a key leaves the computer only to the address the person confirmed for that key.
//!
//! Security controls:
//! - https only, no user name or password in the address, no query or fragment, at most 512 characters; loopback,
//!   link-local and unspecified addresses are refused, so a saved connection cannot reach this computer's own
//!   services or a cloud metadata address with a key attached (CWE-319, CWE-522, CWE-918, NIST SC-8).
//! - Adding a connection, or changing its address or key, needs a native confirmation that names the host and the
//!   key (CWE-862); [`needs_confirmation`] decides. Renaming does not.
//! - The list lives in an encrypted vault slot the window cannot read or write directly (crate::vault
//!   SHELL_SLOTS), so the window cannot quietly point a key at another host (CWE-639).
//! - Bounded: at most [`MAX_CONNECTIONS`] entries; answers capped and model ids allow-listed and capped (CWE-400,
//!   CWE-20); names cleaned of control and bidi characters (CWE-451).
//! - Keys are never returned to the window or logged; the activity log names the host and the key's name only
//!   (CWE-532).
//!
//! Dependencies: url (already in the crate), serde_json; crate::secrets for the key-name rule.

use std::net::IpAddr;

use serde_json::{json, Value};
use url::Url;

use crate::secrets::SECRET_NAME_RE;

/// Connections that can be saved.
pub const MAX_CONNECTIONS: usize = 64;
/// Longest address, in characters.
pub const MAX_URL_CHARS: usize = 512;
/// Longest display name, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Largest `/v1/models` answer read.
pub const MAX_MODELS_REPLY_BYTES: usize = 1024 * 1024;
/// Model ids returned by a test.
pub const MAX_MODELS: usize = 200;
/// Time limit of a test.
pub const TEST_TIMEOUT_MS: u64 = 10_000;

/// What kind of service a connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An OpenAI-compatible provider (`/v1/models`, `/v1/chat/completions`).
    OpenAi,
    /// A P2P-AI gateway (P2P-AI-Gateways serves the same OpenAI-style routes, R-020 of that project).
    P2pAi,
    /// A SearXNG search instance (`/search?format=json`), for web search in Develop chats (plan DEV-26).
    Searxng,
    /// The Brave Search API (fixed address crate::web::BRAVE_API; the key is required), plan DEV-26.
    Brave,
    /// A remote MCP server (connector, streamable HTTP), owner request 2026-12-06: tools for Develop chats
    /// (crate::mcp_client). Signs in with a stored token or OAuth (crate::mcp_oauth).
    Mcp,
    /// An OpenAI-compatible model server on this computer or the home/office network (LM Studio, Ollama, llama.cpp
    /// server, LocalAI, KoboldCpp, Jan, vLLM, AnythingLLM ...), owner request 2026-12-06. The only kind that may use
    /// plain http, and only to loopback or private-network addresses ([`check_local_url`]).
    Local,
    /// A self-hosted GitLab (repositories for Develop, crate::forge), owner request 2026-12-06.
    Gitlab,
    /// A self-hosted Gitea or Forgejo (repositories for Develop, crate::forge), owner request 2026-12-06.
    Gitea,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::OpenAi => "openai",
            Kind::P2pAi => "p2p-ai",
            Kind::Searxng => "searxng",
            Kind::Brave => "brave",
            Kind::Mcp => "mcp",
            Kind::Local => "local",
            Kind::Gitlab => "gitlab",
            Kind::Gitea => "gitea",
        }
    }

    /// True for the kinds that answer chats (OpenAI-style routes).
    pub fn is_chat(self) -> bool {
        matches!(self, Kind::OpenAi | Kind::P2pAi | Kind::Local)
    }

    /// True for the code-hosting kinds (repositories, not chat).
    pub fn is_forge(self) -> bool {
        matches!(self, Kind::Gitlab | Kind::Gitea)
    }

    /// True for the search kinds (they answer searches, not chat).
    pub fn is_search(self) -> bool {
        matches!(self, Kind::Searxng | Kind::Brave)
    }

    fn parse(v: &str) -> Option<Kind> {
        match v {
            "openai" => Some(Kind::OpenAi),
            "p2p-ai" => Some(Kind::P2pAi),
            "searxng" => Some(Kind::Searxng),
            "brave" => Some(Kind::Brave),
            "mcp" => Some(Kind::Mcp),
            "local" => Some(Kind::Local),
            "gitlab" => Some(Kind::Gitlab),
            "gitea" => Some(Kind::Gitea),
            _ => None,
        }
    }
}

/// One saved connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// `^[a-z0-9][a-z0-9-]{0,31}$`.
    pub id: String,
    pub name: String,
    pub kind: Kind,
    /// Checked https address without a trailing slash.
    pub base_url: String,
    /// Name of the key in the key store, or None for a service that needs none.
    pub secret: Option<String>,
}

impl Connection {
    /// The value stored in the vault and shown to the window (it holds a key's name, never the key).
    pub fn to_value(&self) -> Value {
        json!({ "id": self.id, "name": self.name, "kind": self.kind.as_str(), "baseUrl": self.base_url, "secret": self.secret })
    }

    /// The host shown in dialogs and the activity log.
    pub fn host(&self) -> String {
        Url::parse(&self.base_url)
            .ok()
            .and_then(|u| {
                u.host_str().map(|h| match u.port() {
                    Some(p) => format!("{h}:{p}"),
                    None => h.to_string(),
                })
            })
            .unwrap_or_default()
    }
}

/// The stored state: the switch and the list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// Whether the app may contact any connection (off by default; turning it on asks).
    pub enabled: bool,
    pub items: Vec<Connection>,
}

impl State {
    pub fn to_value(&self) -> Value {
        json!({ "v": 1, "enabled": self.enabled, "items": self.items.iter().map(Connection::to_value).collect::<Vec<_>>() })
    }

    /// Reads the stored value; anything malformed is dropped entry by entry, and an unreadable value gives the
    /// default (off, empty), so a damaged file fails closed.
    pub fn from_value(v: &Value) -> State {
        let enabled = v.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        let items = v
            .get("items")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|c| check_connection(c).ok())
                    .take(MAX_CONNECTIONS)
                    .collect()
            })
            .unwrap_or_default();
        State { enabled, items }
    }
}

/// True for an id of the allowed form.
pub fn is_connection_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Removes control, format (bidi) and separator characters and trims; at most `max` characters.
fn clean_name(text: &str, max: usize) -> String {
    let kept: String = text
        .chars()
        .map(|c| {
            // SECURITY: bidi overrides and line separators could disguise a name in a dialog (CWE-451).
            if c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    kept.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max)
        .collect()
}

/// Checks an address and returns it without a trailing slash.
/// Security: see the module notes (CWE-319, CWE-522, CWE-918).
pub fn check_base_url(raw: &str) -> Result<String, &'static str> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().count() > MAX_URL_CHARS || raw.chars().any(char::is_control) {
        return Err("Type the service's https address.");
    }
    let u = Url::parse(raw).map_err(|_| "Type the service's https address.")?;
    if u.scheme() != "https" {
        return Err("Only https addresses are allowed, so the key is never sent in the clear.");
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Put the key under Settings › Keys, not in the address.");
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("The address must not have a ? or # part.");
    }
    let Some(host) = u.host_str() else {
        return Err("The address has no host.");
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6.to_ipv4_mapped().is_some()
            }
        };
        if blocked {
            return Err("That address points at this computer or a link-local address; connections are for other services.");
        }
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err("That address points at this computer; connections are for other services.");
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

/// Checks one connection from the window or the store.
pub fn check_connection(v: &Value) -> Result<Connection, String> {
    let o = v.as_object().ok_or("A connection must be an object.")?;
    let id = o.get("id").and_then(Value::as_str).unwrap_or("");
    if !is_connection_id(id) {
        return Err("The id must be 1 to 32 lowercase letters, digits or dashes.".into());
    }
    if id.starts_with(crate::mcp_stdio::ID_PREFIX) {
        // SECURITY: `stdio-` ids name local connectors (crate::mcp_stdio); a remote connection may not take one,
        // so a tool call can never be routed to the wrong kind of server (CWE-706).
        return Err("Ids that start with stdio- are kept for local connectors.".into());
    }
    let name = clean_name(
        o.get("name").and_then(Value::as_str).unwrap_or(""),
        MAX_NAME_CHARS,
    );
    if name.is_empty() {
        return Err("Give the connection a name.".into());
    }
    let kind = o
        .get("kind")
        .and_then(Value::as_str)
        .and_then(Kind::parse)
        .ok_or("The kind must be openai, p2p-ai, local, searxng, brave, mcp, gitlab or gitea.")?;
    let raw_url = o.get("baseUrl").and_then(Value::as_str).unwrap_or("");
    let base_url = if kind == Kind::Local { check_local_url(raw_url)? } else { check_base_url(raw_url)? };
    let secret = match o.get("secret") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) if SECRET_NAME_RE.is_match(s) => Some(s.clone()),
        Some(_) => return Err("Pick a key from Settings › Keys by its name.".into()),
    };
    if kind == Kind::Local && secret.is_some() && base_url.starts_with("http://") && !is_loopback_url(&base_url) {
        // SECURITY: a key over plain http to another machine would cross the network in the clear (CWE-319).
        return Err("A key over plain http may only go to this computer. Use https for a server on another machine, or no key.".into());
    }
    if kind == Kind::Brave {
        // SECURITY: Brave's key may go only to Brave's fixed API host (CWE-522).
        if !base_url.starts_with("https://api.search.brave.com") {
            return Err("A Brave connection uses https://api.search.brave.com.".into());
        }
        if secret.is_none() {
            return Err("A Brave connection needs its API key (Settings › Keys).".into());
        }
    }
    Ok(Connection {
        id: id.to_string(),
        name,
        kind,
        base_url,
        secret,
    })
}

/// Whether saving `next` over `prev` (None for a new one) needs the person's confirmation: a new connection, a new
/// address, or a different key does; a new name or kind does not.
pub fn needs_confirmation(prev: Option<&Connection>, next: &Connection) -> bool {
    match prev {
        None => true,
        Some(p) => p.base_url != next.base_url || p.secret != next.secret,
    }
}

/// Joins an OpenAI-style route to a base address the way OpenAI-compatible SDKs treat `base_url`: a base that has a
/// path (`https://api.groq.com/openai/v1`, `.../v1beta/openai`, `.../api/paas/v4`) gets `/<tail>` directly; a bare
/// host (`https://gw.example.net`) gets `/v1/<tail>`. `tail` is a fixed route from this crate, never user input.
pub fn api_url(base: &str, tail: &str) -> String {
    let has_path = url::Url::parse(base).map(|u| !u.path().trim_matches('/').is_empty()).unwrap_or(false);
    if has_path {
        format!("{base}/{tail}")
    } else {
        format!("{base}/v1/{tail}")
    }
}

/// Checks the address of a local model server (kind `local`): http or https; the host must be this computer
/// (`localhost`, `127.0.0.0/8`, `::1`) or a private-network IP literal (`10/8`, `172.16/12`, `192.168/16`,
/// `fc00::/7`); no credentials, query or fragment. Host names other than `localhost` are refused, so DNS cannot
/// send the request elsewhere (CWE-918). Returns the address without a trailing `/`.
pub fn check_local_url(raw: &str) -> Result<String, &'static str> {
    const MSG: &str = "Type the server's address on this computer or your network, for example http://127.0.0.1:1234/v1.";
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().count() > MAX_URL_CHARS || raw.chars().any(char::is_control) {
        return Err(MSG);
    }
    let u = Url::parse(raw).map_err(|_| MSG)?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err(MSG);
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Put the key under Settings › Keys, not in the address.");
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("The address must not have a ? or # part.");
    }
    if !is_local_host(u.host_str().unwrap_or("")) {
        return Err("A local server must be on this computer (127.0.0.1) or a private network address (10.x, 172.16-31.x, 192.168.x).");
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

/// True for `localhost`, loopback and private-network IP literals (see [`check_local_url`]).
pub fn is_local_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

/// True when the address's host is this computer.
pub fn is_loopback_url(url: &str) -> bool {
    let Ok(u) = Url::parse(url) else { return false };
    let host = u.host_str().unwrap_or("");
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost") || bare.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// The address a test asks: `<base>/models` for a base with a path (e.g. ending in `/v1`), else `<base>/v1/models`.
pub fn models_url(base: &str) -> String {
    api_url(base, "models")
}

/// Model ids from an OpenAI-style `{ data: [{ id }] }` answer: allow-listed characters, at most 128 each and
/// [`MAX_MODELS`] in all.
pub fn parse_models(text: &str) -> Option<Vec<String>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let data = v.get("data")?.as_array()?;
    Some(
        data.iter()
            .filter_map(|m| m.get("id").and_then(Value::as_str))
            // SECURITY: only plain model-name characters reach the window (CWE-20, CWE-79 defence in depth).
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b))
            })
            .take(MAX_MODELS)
            .map(str::to_string)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_servers_take_http_only_on_this_computer_or_the_private_network() {
        assert_eq!(check_local_url("http://127.0.0.1:1234/v1/").unwrap(), "http://127.0.0.1:1234/v1");
        assert!(check_local_url("http://localhost:11434").is_ok());
        assert!(check_local_url("http://192.168.1.20:1234/v1").is_ok());
        assert!(check_local_url("http://[::1]:8080").is_ok());
        for bad in ["http://example.com:1234", "http://8.8.8.8/v1", "http://169.254.169.254/", "ftp://127.0.0.1/",
                    "http://u:p@127.0.0.1/", "http://127.0.0.1/?a=1", "http://localhost.evil.test/"] {
            assert!(check_local_url(bad).is_err(), "{bad}");
        }
        let with_key = |url: &str| check_connection(&json!({"id":"lm","name":"LM","kind":"local","baseUrl":url,"secret":"LM_KEY"}));
        assert!(with_key("http://127.0.0.1:1234/v1").is_ok());
        assert!(with_key("http://192.168.1.20:1234/v1").is_err());
        assert!(with_key("https://192.168.1.20:1234/v1").is_ok());
        assert!(check_connection(&json!({"id":"x","name":"X","kind":"openai","baseUrl":"http://127.0.0.1:1234/v1"})).is_err());
        assert!(Kind::Local.is_chat() && Kind::Gitea.is_forge() && !Kind::Mcp.is_chat());
    }


    fn conn(url: &str, secret: Option<&str>) -> Value {
        json!({ "id": "lab-1", "name": "Lab \u{202e}gateway", "kind": "p2p-ai", "baseUrl": url, "secret": secret })
    }

    #[test]
    fn only_https_addresses_of_other_hosts_are_kept() {
        assert_eq!(
            check_base_url("https://api.example.com/v1/").unwrap(),
            "https://api.example.com/v1"
        );
        assert_eq!(
            check_base_url("https://gw.example.net:8443").unwrap(),
            "https://gw.example.net:8443"
        );
        for bad in [
            "http://api.example.com",
            "https://user:pw@api.example.com",
            "https://api.example.com/?key=x",
            "https://api.example.com/#x",
            "https://127.0.0.1:11435",
            "https://localhost",
            "https://a.localhost",
            "https://[::1]/",
            "https://169.254.169.254/latest",
            "https://0.0.0.0",
            "https://[::ffff:127.0.0.1]",
            "https://[fe80::1]",
            "ftp://x",
            "",
        ] {
            assert!(check_base_url(bad).is_err(), "{bad}");
        }
        assert!(check_base_url(&format!("https://e.com/{}", "a".repeat(600))).is_err());
    }

    #[test]
    fn connections_are_checked_and_cleaned() {
        let c = check_connection(&conn("https://gw.example.net", Some("P2P_TOKEN"))).unwrap();
        assert_eq!(c.name, "Lab gateway", "bidi override removed (CWE-451)");
        assert_eq!(c.host(), "gw.example.net");
        assert!(check_connection(
            &json!({"id": "Bad Id", "name": "x", "kind": "openai", "baseUrl": "https://e.com"})
        )
        .is_err());
        assert!(check_connection(
            &json!({"id": "a", "name": "x", "kind": "other", "baseUrl": "https://e.com"})
        )
        .is_err());
        assert!(check_connection(&conn("https://e.com", Some("../x"))).is_err());
        assert!(check_connection(
            &json!({"id": "a", "name": " \u{2028} ", "kind": "openai", "baseUrl": "https://e.com"})
        )
        .is_err());
        let state = State::from_value(
            &json!({"enabled": true, "items": [conn("https://e.com", None), conn("http://e.com", None), 5]}),
        );
        assert_eq!(state.items.len(), 1, "malformed stored entries are dropped");
        assert_eq!(
            State::from_value(&json!("garbage")),
            State::default(),
            "fails closed"
        );
    }

    #[test]
    fn a_new_address_or_key_asks_and_a_rename_does_not() {
        let a = check_connection(&conn("https://e.com", Some("K"))).unwrap();
        let mut renamed = a.clone();
        renamed.name = "Other".into();
        let mut moved = a.clone();
        moved.base_url = "https://evil.example".into();
        let mut rekeyed = a.clone();
        rekeyed.secret = Some("OTHER".into());
        assert!(needs_confirmation(None, &a));
        assert!(!needs_confirmation(Some(&a), &renamed));
        assert!(
            needs_confirmation(Some(&a), &moved),
            "CWE-522: a key never follows a new address silently"
        );
        assert!(needs_confirmation(Some(&a), &rekeyed));
    }

    #[test]
    fn model_lists_are_allow_listed_and_capped() {
        assert_eq!(models_url("https://e.com/v1"), "https://e.com/v1/models");
        assert_eq!(models_url("https://e.com"), "https://e.com/v1/models");
        assert_eq!(models_url("https://api.groq.com/openai/v1"), "https://api.groq.com/openai/v1/models");
        assert_eq!(api_url("https://generativelanguage.googleapis.com/v1beta/openai", "chat/completions"), "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions");
        assert_eq!(api_url("https://open.bigmodel.cn/api/paas/v4", "models"), "https://open.bigmodel.cn/api/paas/v4/models");
        let many: Vec<Value> = (0..300).map(|i| json!({"id": format!("m{i}")})).collect();
        assert_eq!(
            parse_models(&json!({"data": many}).to_string())
                .unwrap()
                .len(),
            MAX_MODELS
        );
        let odd = parse_models(
            &json!({"data": [{"id": "gpt-4o"}, {"id": "<img src=x>"}, {"id": 5}, {}]}).to_string(),
        )
        .unwrap();
        assert_eq!(odd, vec!["gpt-4o".to_string()]);
        assert!(parse_models("not json").is_none());
    }
}
