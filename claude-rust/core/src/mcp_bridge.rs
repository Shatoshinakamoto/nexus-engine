//! File: claude-rust/core/src/mcp_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: connectors in NEXUS Desktop (owner request 2026-12-06: "include all the default connections that
//! Claude supports"). A connector is a saved Connection of kind `mcp`: a remote MCP server reached over the
//! streamable HTTP transport. Bridge methods:
//! - `mcp.tools {id}`: the connector's tools (initialize + tools/list);
//! - `mcp.call {id, tool, arguments, place?}` (`place`: crate::tool_place): run one tool, after the person allows that call in a native dialog;
//! - `mcp.signIn {id}`: OAuth 2.1 sign-in in the system browser (PKCE, loopback redirect), tokens kept in the
//!   encrypted key store under `mcp-oauth.<id>`;
//! - `mcp.signOut {id}`: forget those tokens.
//! Inputs: window payloads (untrusted); server answers, metadata and the browser redirect (untrusted).
//! Outputs: checked tool lists and tool results as text; never a token.
//!
//! Security controls:
//! - Everything is refused while Connections are off; only saved `mcp` connections, only their confirmed https
//!   address (crate::connections::check_base_url) and OAuth endpoints that pass crate::mcp_oauth::check_endpoint
//!   (CWE-918). No redirects are followed.
//! - Every tool call asks in a native dialog that names the connector, the tool and the arguments (NIST AC-3,
//!   OWASP LLM06 excessive agency): a model can ask for a tool, never run one by itself.
//! - Sign-in: the person approves the sign-in host first; PKCE S256 and a random state; the redirect listener is
//!   bound to 127.0.0.1 on a random port, accepts one matching GET /callback within 5 minutes, then closes
//!   (RFC 8252, CWE-352, CWE-400). Tokens go to the key store (encrypted), only to that connector, and never to
//!   the window or the logs (CWE-522, CWE-532). Stale tokens are refreshed with the refresh token.
//! - The activity log records host, tool name and decision, never arguments or results (NIST AU-2, CWE-532).
//!
//! Dependencies: crate::mcp_client, crate::mcp_oauth, crate::catalog_search (HTTP), crate::secrets, tokio (net).

use super::*;
use crate::catalog_search::{FetchError, HttpAnswer, HttpCall};
use crate::mcp_client as mc;
use crate::mcp_oauth as mo;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Live MCP sessions by connection id: (Mcp-Session-Id or empty, negotiated protocol version).
static SESSIONS: LazyLock<Mutex<HashMap<String, (String, String)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

const MCP_TIMEOUT: Duration = Duration::from_secs(60);
const SIGN_IN_WAIT: Duration = Duration::from_secs(300);

fn mcp_bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

fn net_failure(e: FetchError) -> Value {
    match e {
        FetchError::Timeout => json!({ "ok": false, "error": "The connector did not answer in time.", "code": "E_TIMEOUT" }),
        FetchError::TooLarge => json!({ "ok": false, "error": "The connector sent more than 4 MiB.", "code": "E_TOO_LARGE" }),
        FetchError::Unreachable => json!({ "ok": false, "error": "The connector could not be reached.", "code": "E_UNAVAILABLE" }),
    }
}

/// A session id as the spec allows it (visible ASCII), at most 256 characters.
fn clean_session(id: Option<String>) -> String {
    id.filter(|s| s.len() <= 256 && s.bytes().all(|b| (0x21..=0x7e).contains(&b))).unwrap_or_default()
}

fn now_u64() -> u64 {
    crate::develop::now_ms().max(0.0) as u64
}

/// How a request to a connector authenticates.
enum Auth {
    None,
    Bearer(String),
}

impl Bridge {
    /// The saved `mcp` connection `id` while Connections are on, or the error answer.
    async fn mcp_connection(&self, p: &Value) -> Result<Result<crate::connections::Connection, Value>, BridgeError> {
        let Some(id) = field(p, "id").and_then(Value::as_str).filter(|i| crate::connections::is_connection_id(i)) else {
            return Ok(Err(mcp_bad("Unknown connector.")));
        };
        let st = self.connections_state().await?;
        if !st.enabled {
            return Ok(Err(json!({ "ok": false, "error": "Connections are off. Switch them on in Connections first.", "code": "E_PRIVACY_LOCK" })));
        }
        Ok(st
            .items
            .into_iter()
            .find(|c| c.id == id && c.kind == crate::connections::Kind::Mcp)
            .ok_or_else(|| mcp_bad("Unknown connector.")))
    }

    /// The token for a connector: its own key (Settings › Keys), else its OAuth tokens (refreshed when stale).
    async fn mcp_auth(&self, c: &crate::connections::Connection) -> Result<Result<Auth, Value>, BridgeError> {
        let secrets = Arc::clone(&self.deps.secrets);
        if let Some(name) = c.secret.clone() {
            return Ok(match blocking(move || secrets.get(&name)).await? {
                Some(k) => Ok(Auth::Bearer(k)),
                None => Err(mcp_bad("The key this connector uses is not stored. Add it under Settings › Keys.")),
            });
        }
        let sname = mo::secret_name(&c.id);
        let s2 = Arc::clone(&self.deps.secrets);
        let Some(raw) = blocking(move || s2.get(&sname)).await? else {
            return Ok(Ok(Auth::None));
        };
        let Some(tokens) = serde_json::from_str::<Value>(&raw).ok().as_ref().and_then(mo::TokenSet::from_json) else {
            return Ok(Ok(Auth::None));
        };
        // SECURITY: a token is only used for the connector it was issued for (RFC 8707 resource binding).
        if tokens.resource != c.base_url {
            return Ok(Ok(Auth::None));
        }
        if !tokens.stale(now_u64()) {
            return Ok(Ok(Auth::Bearer(tokens.access_token)));
        }
        Ok(match self.mcp_refresh(c, &tokens).await? {
            Some(t) => Ok(Auth::Bearer(t.access_token)),
            None => Err(json!({ "ok": false, "error": "The sign-in for this connector ended. Sign in again.", "code": "E_SIGN_IN" })),
        })
    }

    /// Refreshes OAuth tokens; stores and returns the new set, or None when the refresh failed.
    async fn mcp_refresh(&self, c: &crate::connections::Connection, t: &mo::TokenSet) -> Result<Option<mo::TokenSet>, BridgeError> {
        let Some(rt) = t.refresh_token.clone() else { return Ok(None) };
        if mo::check_endpoint(&t.token_endpoint).is_none() {
            return Ok(None);
        }
        let body = mo::form(&[("grant_type", "refresh_token"), ("refresh_token", &rt), ("client_id", &t.client_id), ("resource", &t.resource)]);
        let ans = self.mcp_send("POST", &t.token_endpoint, vec![("content-type", "application/x-www-form-urlencoded".into()), ("accept", "application/json".into())], Some(body), mo::MAX_META_BYTES).await;
        let Ok(a) = ans else { return Ok(None) };
        if !(200..300).contains(&a.status) {
            return Ok(None);
        }
        let Ok(next) = mo::parse_token(&a.text, now_u64(), &t.client_id, &t.token_endpoint, &t.resource, Some(&rt)) else {
            return Ok(None);
        };
        self.mcp_store_tokens(&c.id, &next).await?;
        Ok(Some(next))
    }

    async fn mcp_store_tokens(&self, id: &str, t: &mo::TokenSet) -> Result<(), BridgeError> {
        let secrets = Arc::clone(&self.deps.secrets);
        let name = Value::String(mo::secret_name(id));
        let value = Value::String(t.to_json().to_string());
        blocking(move || secrets.set(Some(&name), Some(&value))).await
    }

    async fn mcp_send(&self, method: &'static str, url: &str, headers: Vec<(&'static str, String)>, body: Option<String>, max: usize) -> Result<HttpAnswer, FetchError> {
        self.deps
            .catalog
            .send(HttpCall { method, url: url.to_string(), headers, body, timeout: MCP_TIMEOUT, max_bytes: max })
            .await
    }

    /// One JSON-RPC exchange with the connector (session and auth headers added); returns the HTTP answer.
    async fn mcp_post(&self, c: &crate::connections::Connection, auth: &Auth, body: String) -> Result<HttpAnswer, FetchError> {
        let (sid, ver) = SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).get(&c.id).cloned().unwrap_or_default();
        let mut h: Vec<(&'static str, String)> = vec![
            ("content-type", "application/json".into()),
            ("accept", "application/json, text/event-stream".into()),
        ];
        if !sid.is_empty() {
            h.push(("mcp-session-id", sid));
        }
        if !ver.is_empty() {
            h.push(("mcp-protocol-version", ver));
        }
        if let Auth::Bearer(t) = auth {
            h.push(("authorization", format!("Bearer {t}")));
        }
        self.mcp_send("POST", &c.base_url, h, Some(body), mc::MAX_REPLY_BYTES).await
    }

    /// Starts a session when there is none. Returns an error answer, or None when ready.
    async fn mcp_ensure_session(&self, c: &crate::connections::Connection, auth: &Auth) -> Result<Option<Value>, BridgeError> {
        if SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&c.id) {
            return Ok(None);
        }
        let version = self.deps.info.get("version").and_then(Value::as_str).unwrap_or("0").to_string();
        let a = match self.mcp_post(c, auth, mc::initialize(1, &version)).await {
            Ok(a) => a,
            Err(e) => return Ok(Some(net_failure(e))),
        };
        if a.status == 401 || a.status == 403 {
            return Ok(Some(json!({ "ok": false, "error": "This connector needs you to sign in (or a valid key).", "code": "E_SIGN_IN" })));
        }
        if !(200..300).contains(&a.status) {
            return Ok(Some(mcp_bad(format!("The connector answered with HTTP {}.", a.status))));
        }
        let Some(resp) = mc::find_response(&a.content_type, &a.text, 1) else {
            return Ok(Some(mcp_bad("The connector did not answer like an MCP server.")));
        };
        let result = match mc::result_of(&resp) {
            Ok(r) => r,
            Err(e) => return Ok(Some(mcp_bad(e))),
        };
        let ver = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .filter(|v| v.len() <= 32 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            .unwrap_or(mc::PROTOCOL_VERSION)
            .to_string();
        SESSIONS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(c.id.clone(), (clean_session(a.session_id), ver));
        // The notification has no answer worth reading; a failure shows up on the next request.
        let _ = self.mcp_post(c, auth, mc::initialized()).await;
        Ok(None)
    }

    /// Sends one request in a session, starting it again once when the server forgot it (HTTP 404).
    async fn mcp_rpc(&self, c: &crate::connections::Connection, id: u64, body: String) -> Result<Result<Value, Value>, BridgeError> {
        let auth = match self.mcp_auth(c).await? {
            Ok(a) => a,
            Err(v) => return Ok(Err(v)),
        };
        for attempt in 0..2 {
            if let Some(err) = self.mcp_ensure_session(c, &auth).await? {
                return Ok(Err(err));
            }
            let a = match self.mcp_post(c, &auth, body.clone()).await {
                Ok(a) => a,
                Err(e) => return Ok(Err(net_failure(e))),
            };
            if a.status == 404 && attempt == 0 {
                SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).remove(&c.id);
                continue;
            }
            if a.status == 401 || a.status == 403 {
                SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).remove(&c.id);
                return Ok(Err(json!({ "ok": false, "error": "The connector refused the sign-in. Sign in again.", "code": "E_SIGN_IN" })));
            }
            if !(200..300).contains(&a.status) {
                return Ok(Err(mcp_bad(format!("The connector answered with HTTP {}.", a.status))));
            }
            return Ok(match mc::find_response(&a.content_type, &a.text, id).map(|r| mc::result_of(&r)) {
                Some(Ok(r)) => Ok(r),
                Some(Err(e)) => Err(mcp_bad(e)),
                None => Err(mcp_bad("The connector did not answer like an MCP server.")),
            });
        }
        Ok(Err(mcp_bad("The connector lost the session.")))
    }

    /// `mcp.tools {id}`.
    pub(super) async fn mcp_tools(&self, p: &Value) -> Result<Value, BridgeError> {
        let c = match self.mcp_connection(p).await? {
            Ok(c) => c,
            Err(v) => return Ok(v),
        };
        let mut tools: Vec<mc::Tool> = Vec::new();
        let mut cursor: Option<String> = None;
        for page in 0..5u64 {
            let r = match self.mcp_rpc(&c, 10 + page, mc::tools_list(10 + page, cursor.as_deref())).await? {
                Ok(r) => r,
                Err(v) => return Ok(v),
            };
            let (more, next) = mc::parse_tools(&r);
            tools.extend(more);
            cursor = next;
            if cursor.is_none() || tools.len() >= mc::MAX_TOOLS {
                break;
            }
        }
        tools.truncate(mc::MAX_TOOLS);
        Ok(json!({ "ok": true, "tools": tools.iter().map(mc::Tool::to_json).collect::<Vec<_>>() }))
    }

    /// `mcp.call {id, tool, arguments}`: asks the person, then runs the tool.
    pub(super) async fn mcp_call(&self, p: &Value) -> Result<Value, BridgeError> {
        let c = match self.mcp_connection(p).await? {
            Ok(c) => c,
            Err(v) => return Ok(v),
        };
        let tool = field(p, "tool").and_then(Value::as_str).unwrap_or("").to_string();
        let args = field(p, "arguments").cloned().unwrap_or_else(|| json!({}));
        let body = match mc::tools_call(100, &tool, &args) {
            Ok(b) => b,
            Err(e) => return Ok(mcp_bad(e)),
        };
        let host = c.host();
        let shown = args.to_string();
        // SECURITY: a model may only ask; each call runs after the person allows it (OWASP LLM06, NIST AC-3).
        let req = ApprovalRequest {
            action: "mcp.call".into(),
            target: utf16_prefix(&format!("{host} {tool}"), 200),
            title: format!("Run {} on {}?", crate::describe::quote(&tool, 80), crate::describe::quote(&c.name, 80)),
            detail: vec![
                format!("Connector: {} ({})", crate::describe::quote(&c.name, 80), crate::describe::quote(&host, 80)),
                // SECURITY: NTI-69: the model-written arguments are the action, so they are shown in full; the
                // dialog pages long text and refuses a request too long to show (CWE-451), never a cut copy.
                format!("Arguments: {}", crate::describe::quote(&shown, crate::describe::FULL)),
                crate::tool_place::Place::Elsewhere.line().into(),
                "A Develop chat asked for this tool. It may read or change data in that service.".into(),
            ],
            body: json!({ "id": c.id, "tool": tool }),
            allow_label: Some("Run".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "The tool did not run."));
        }
        let out = match self.mcp_rpc(&c, 100, body).await? {
            Ok(r) => {
                let (text, is_error) = mc::result_text(&r);
                json!({ "ok": true, "text": text, "isError": is_error })
            }
            Err(v) => v,
        };
        self.audit(NewAuditEntry {
            action: "mcp.call".into(),
            target: utf16_prefix(&format!("{host} {tool}"), 200),
            decision: "allowed".into(),
            detail: if out["ok"] == true { "Ran".into() } else { "Failed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }

    /// `mcp.signOut {id}`: forgets the connector's OAuth tokens and session.
    pub(super) async fn mcp_sign_out(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(id) = field(p, "id").and_then(Value::as_str).filter(|i| crate::connections::is_connection_id(i)).map(str::to_string) else {
            return Ok(mcp_bad("Unknown connector."));
        };
        SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        let secrets = Arc::clone(&self.deps.secrets);
        let name = mo::secret_name(&id);
        let removed = blocking(move || secrets.remove(&name)).await?;
        Ok(json!({ "ok": true, "removed": removed }))
    }

    /// GETs a metadata document (https endpoints only).
    async fn mcp_get_meta(&self, url: &str) -> Option<String> {
        let url = mo::check_endpoint(url)?;
        let a = self.mcp_send("GET", &url, vec![("accept", "application/json".into())], None, mo::MAX_META_BYTES).await.ok()?;
        (200..300).contains(&a.status).then_some(a.text)
    }

    /// `mcp.signIn {id}`: OAuth 2.1 sign-in in the system browser.
    pub(super) async fn mcp_sign_in(&self, p: &Value) -> Result<Value, BridgeError> {
        let c = match self.mcp_connection(p).await? {
            Ok(c) => c,
            Err(v) => return Ok(v),
        };
        if c.secret.is_some() {
            return Ok(mcp_bad("This connector uses a key from Settings › Keys; remove the key in Connections to sign in instead."));
        }
        // 1. Ask the connector without a token: a 401 names its protected resource metadata.
        let version = self.deps.info.get("version").and_then(Value::as_str).unwrap_or("0").to_string();
        let probe = self
            .mcp_send(
                "POST",
                &c.base_url,
                vec![("content-type", "application/json".into()), ("accept", "application/json, text/event-stream".into())],
                Some(mc::initialize(1, &version)),
                mc::MAX_REPLY_BYTES,
            )
            .await;
        let probe = match probe {
            Ok(a) => a,
            Err(e) => return Ok(net_failure(e)),
        };
        if (200..300).contains(&probe.status) {
            return Ok(json!({ "ok": true, "note": "This connector works without signing in." }));
        }
        let mut candidates: Vec<String> = probe.www_authenticate.as_deref().and_then(mo::resource_metadata_from_header).into_iter().collect();
        candidates.extend(mo::resource_metadata_candidates(&c.base_url));
        let mut issuer_scopes = None;
        for u in candidates {
            if let Some(t) = self.mcp_get_meta(&u).await {
                if let Some(x) = mo::parse_resource_metadata(&t) {
                    issuer_scopes = Some(x);
                    break;
                }
            }
        }
        // Servers on the 2025-03-26 spec have no resource metadata: the connector's origin is the issuer.
        let (issuer, scopes) = issuer_scopes.unwrap_or_else(|| {
            (url::Url::parse(&c.base_url).map(|u| u.origin().ascii_serialization()).unwrap_or_default(), Vec::new())
        });
        let mut server = None;
        let mut last_err = "The sign-in server's details could not be found.";
        for u in mo::auth_metadata_candidates(&issuer) {
            if let Some(t) = self.mcp_get_meta(&u).await {
                match mo::parse_auth_metadata(&t, &scopes) {
                    Ok(s) => {
                        server = Some(s);
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
        }
        let Some(server) = server else { return Ok(mcp_bad(last_err)) };
        let Some(reg) = server.registration_endpoint.clone() else {
            return Ok(mcp_bad("This connector's sign-in server does not let apps register themselves; use a key from the service instead (Settings › Keys)."));
        };
        // 2. Loopback listener on a random port (RFC 8252 §7.3).
        let listener = match tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await {
            Ok(l) => l,
            Err(_) => return Ok(mcp_bad("The app could not open its sign-in listener.")),
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let redirect = format!("http://127.0.0.1:{port}/callback");
        // 3. Register as a public client.
        let r = self
            .mcp_send("POST", &reg, vec![("content-type", "application/json".into()), ("accept", "application/json".into())], Some(mo::registration_body(&redirect)), mo::MAX_META_BYTES)
            .await;
        let client_id = match r {
            Ok(a) if (200..300).contains(&a.status) => match mo::parse_registration(&a.text) {
                Some(id) => id,
                None => return Ok(mcp_bad("The sign-in server's registration answer could not be read.")),
            },
            Ok(_) => return Ok(mcp_bad("The sign-in server refused to register the app.")),
            Err(e) => return Ok(net_failure(e)),
        };
        let Ok((verifier, challenge, state)) = mo::pkce() else {
            return Ok(mcp_bad("The system random generator failed."));
        };
        let Some(url) = mo::authorize_url(&server, &client_id, &redirect, &challenge, &state, &c.base_url) else {
            return Ok(mcp_bad("The sign-in address could not be built."));
        };
        let auth_host = url::Url::parse(&server.authorization_endpoint).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
        // 4. The person approves the hosts before the browser opens.
        let req = ApprovalRequest {
            action: "mcp.signIn".into(),
            target: utf16_prefix(&c.host(), 200),
            title: format!("Sign in to {}?", crate::describe::quote(&c.name, 80)),
            detail: vec![
                format!("Connector: {}", crate::describe::quote(&c.host(), 80)),
                format!("Sign-in page: {}", crate::describe::quote(&auth_host, 80)),
                if server.scopes.is_empty() { "Access: what the service asks for on its page.".into() } else { format!("Access asked: {}", crate::describe::quote(&server.scopes.join(" "), 200)) },
                "Your browser opens the service's own page. The app keeps the sign-in in its encrypted key store.".into(),
            ],
            body: json!({ "id": c.id, "host": auth_host }),
            allow_label: Some("Open sign-in page".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Not signed in."));
        }
        if let Err(e) = self.deps.shell.open_sign_in(url).await {
            return Ok(mcp_bad(format!("The browser could not be opened: {}", crate::mcp_client::clean_text(&e, 120))));
        }
        // 5. Wait for the one redirect that carries our state.
        let code = match tokio::time::timeout(SIGN_IN_WAIT, wait_for_code(&listener, &state)).await {
            Ok(Ok(code)) => code,
            Ok(Err(e)) => return Ok(mcp_bad(format!("Not signed in: {e}."))),
            Err(_) => return Ok(json!({ "ok": false, "error": "No sign-in within 5 minutes.", "code": "E_TIMEOUT" })),
        };
        drop(listener);
        // 6. Exchange the code (with the PKCE verifier) for tokens.
        let body = mo::form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect),
            ("client_id", &client_id),
            ("code_verifier", &verifier),
            ("resource", &c.base_url),
        ]);
        let ans = self
            .mcp_send("POST", &server.token_endpoint, vec![("content-type", "application/x-www-form-urlencoded".into()), ("accept", "application/json".into())], Some(body), mo::MAX_META_BYTES)
            .await;
        let tokens = match ans {
            Ok(a) => match mo::parse_token(&a.text, now_u64(), &client_id, &server.token_endpoint, &c.base_url, None) {
                Ok(t) => t,
                Err(e) => return Ok(mcp_bad(e)),
            },
            Err(e) => return Ok(net_failure(e)),
        };
        self.mcp_store_tokens(&c.id, &tokens).await?;
        SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).remove(&c.id);
        self.audit(NewAuditEntry {
            action: "mcp.signIn".into(),
            target: utf16_prefix(&c.host(), 200),
            decision: "allowed".into(),
            detail: "Signed in".into(),
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(json!({ "ok": true }))
    }
}

/// Accepts loopback connections until one is `GET /callback` with the expected state; answers each with a small
/// page. Other requests (favicon, probes) get 404 and are ignored.
async fn wait_for_code(listener: &tokio::net::TcpListener, state: &str) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for _ in 0..32 {
        let (mut sock, peer) = listener.accept().await.map_err(|_| "the sign-in listener failed".to_string())?;
        // SECURITY: only this computer can reach the listener (bound to 127.0.0.1); checked again here.
        if !peer.ip().is_loopback() {
            continue;
        }
        let mut buf = vec![0u8; 8192];
        let n = match tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            _ => continue,
        };
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        let parsed = mo::parse_callback(&head);
        let (status, page) = match &parsed {
            Ok((_, s)) if mo::same_state(s, state) => ("200 OK", "Signed in. You can close this tab and go back to NEXUS Desktop."),
            Ok(_) => ("400 Bad Request", "This sign-in did not start in NEXUS Desktop."),
            Err(e) if e.starts_with("sign-in was") => ("200 OK", "Sign-in was cancelled. You can close this tab."),
            Err(_) => ("404 Not Found", "Not found."),
        };
        let html = format!("<!DOCTYPE html><meta charset=utf-8><title>NEXUS Desktop</title><p style=\"font:16px system-ui;margin:40px\">{page}</p>");
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{html}",
            html.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.shutdown().await;
        match parsed {
            Ok((code, s)) if mo::same_state(&s, state) => return Ok(code),
            Err(e) if e.starts_with("sign-in was") => return Err(e),
            _ => continue,
        }
    }
    Err("too many unrelated requests reached the sign-in listener".into())
}
