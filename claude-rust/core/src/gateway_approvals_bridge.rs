//! File: claude-rust/core/src/gateway_approvals_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: NTI-86, the desktop view of the MCP gateway's held tool calls. A tool the person set to "Ask me first"
//! (Tools › Gateway, `mcp.approvalTools`) never runs on its own: the gateway holds each call and answers the caller
//! with an approval id (packages/mcp-gateway/src/host/approvals.ts). Bridge methods:
//! - `gatewayApprovals.list`: the held calls (server, tool, the exact arguments, times), read from the gateway's
//!   `GET /v1/approvals` with the approver token, which only the shell holds;
//! - `gatewayApprovals.decide {id, decision}`: `decline` declines the call; `approve` re-reads the call from the
//!   gateway and asks in a native dialog that shows server, tool and the whole arguments; only the person's "Run
//!   once" there sends the approval (`POST /v1/approvals/decide`).
//! Inputs: window payloads (untrusted: an id and a decision word); the gateway's answers (local, still checked).
//! Outputs: checked held-call lists; decisions. Never the approver token.
//!
//! Security controls:
//! - No bridge method approves anything by itself: an approval needs the person's answer in the native dialog the
//!   window cannot draw over or click (CWE-862, NIST AC-3), the same rule as crate::approvals. Declining is always
//!   allowed from the window (deny is safe).
//! - What the dialog shows is what runs: the arguments come from the gateway's own list for that id, never from
//!   the window, and the gateway binds the approval to the SHA-256 of server, tool and canonical arguments, used
//!   once (CWE-345, CWE-294, CWE-451). The arguments are shown whole (crate::describe::FULL); the dialog refuses a
//!   request too long to page rather than show a cut copy.
//! - Separation of duties (NIST AC-5): the approver token is a different CSPRNG secret from the gateway token the
//!   proxy uses to call tools, so a caller cannot approve its own call; it stays in the shell (CWE-522).
//! - The gateway's answer is size-capped and checked field by field (id format, name lengths, no control
//!   characters, object arguments, at most 16 calls); a malformed list is refused whole (CWE-20, CWE-400).
//! - The activity log records server, tool, decision and the request digest, never the arguments (NIST AU-2,
//!   CWE-532).
//!
//! Dependencies: crate::approvals (native dialog), crate::http (loopback client), serde_json.

use super::*;

/// Held calls the gateway keeps at once (MAX_PENDING in packages/mcp-gateway/src/host/approvals.ts).
const MAX_HELD: usize = 16;
/// Largest list answer read: 16 calls whose arguments may each be up to the proxy's 256 KiB request cap.
const MAX_LIST_BYTES: usize = 16 * 256 * 1024 + 64 * 1024;
/// Longest server or tool name accepted from the gateway (config.rs allows 193 for "server:tool").
const MAX_NAME_CHARS: usize = 200;
/// How long the shell waits for the gateway.
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(10);

/// One held call as the gateway lists it, after the checks in [`parse_held`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct HeldCall {
    pub id: String,
    pub server: String,
    pub tool: String,
    /// The exact arguments the call would run with (a JSON object).
    pub arguments: Value,
    pub created_at: f64,
    pub expires_at: f64,
}

/// True for an approval id in the gateway's form: 32 lowercase hex characters (isApprovalId in approvals.ts).
pub(crate) fn is_held_id(v: &str) -> bool {
    v.len() == 32 && v.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A server or tool name from the gateway: 1..=200 characters, no control, separator or bidi characters.
fn plain_name(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?;
    let ok = !s.is_empty()
        && s.chars().count() <= MAX_NAME_CHARS
        && !s.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'));
    ok.then(|| s.to_string())
}

/// Parses the gateway's `GET /v1/approvals` answer.
/// @param text the reply body (from the local gateway; still treated as untrusted input).
/// @returns the held calls oldest first, or None when any part is malformed (the list is then refused whole).
/// Security: CWE-20 input validation; CWE-400 (at most [`MAX_HELD`] calls).
pub(crate) fn parse_held(text: &str) -> Option<Vec<HeldCall>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let list = v.get("approvals")?.as_array()?;
    if list.len() > MAX_HELD {
        return None;
    }
    let mut out = Vec::with_capacity(list.len());
    for e in list {
        let id = e.get("id")?.as_str().filter(|s| is_held_id(s))?.to_string();
        let server = plain_name(e.get("server"))?;
        let tool = plain_name(e.get("tool"))?;
        let arguments = e.get("arguments").filter(|a| a.is_object())?.clone();
        let created_at = e.get("created_at")?.as_f64().filter(|n| n.is_finite())?;
        let expires_at = e.get("expires_at")?.as_f64().filter(|n| n.is_finite())?;
        // Only calls that still wait are listed by the gateway; anything else means the answer is not its own.
        if e.get("status").and_then(Value::as_str) != Some("pending") {
            return None;
        }
        out.push(HeldCall {
            id,
            server,
            tool,
            arguments,
            created_at,
            expires_at,
        });
    }
    Some(out)
}

/// The arguments as the window and the dialog show them: indented JSON, whole.
pub(crate) fn arguments_text(args: &Value) -> String {
    serde_json::to_string_pretty(args).unwrap_or_else(|_| "{}".to_string())
}

fn unavailable(msg: &str) -> Value {
    json!({ "ok": false, "error": msg, "code": "E_UNAVAILABLE" })
}

impl Bridge {
    /// Builds one request to the gateway's approval routes, with the shell's approver token.
    fn gateway_request(
        &self,
        port: u16,
        method: &'static str,
        path: &str,
        body: Option<Value>,
        token: &str,
    ) -> HttpRequest {
        let mut req = HttpRequest::new(port, method, path, body);
        req.timeout = GATEWAY_TIMEOUT;
        req.max_bytes = MAX_LIST_BYTES;
        // SECURITY: the approver token is added here by the shell and never leaves it (CWE-522, NIST AC-5).
        req.headers = vec![("authorization".to_string(), format!("Bearer {token}"))];
        req
    }

    /// The gateway's port and the approver token, or the answer that explains why the held calls cannot be read.
    fn gateway_access(&self) -> Result<(u16, String), Value> {
        let cfg = self.deps.config.get();
        if !cfg.services.gateway.enabled {
            return Err(unavailable("The MCP gateway is turned off in Settings › Services."));
        }
        let svc = self.service(ServiceId::Gateway);
        if !svc.state.is_up() {
            return Err(unavailable("The MCP gateway is not running. Start it on Home first."));
        }
        let Some(token) = self.deps.services.approver_token() else {
            return Err(unavailable(
                "This version of NEXUS Desktop cannot read the gateway's held calls.",
            ));
        };
        Ok((svc.port, token))
    }

    /// Reads the held calls from the gateway.
    async fn gateway_held(&self) -> Result<Result<Vec<HeldCall>, Value>, BridgeError> {
        let (port, token) = match self.gateway_access() {
            Ok(x) => x,
            Err(v) => return Ok(Err(v)),
        };
        let reply = match self
            .deps
            .http
            .request(self.gateway_request(port, "GET", "/v1/approvals", None, &token))
            .await
        {
            Ok(r) => r,
            Err(e) => return Ok(Err(failure(&e))),
        };
        Ok(match reply.status {
            200 => match parse_held(&reply.text) {
                Some(list) => Ok(list),
                None => Err(unavailable("The gateway's list of held calls could not be read.")),
            },
            // The gateway answers 404 when it was started without a hold list (before the setting was saved).
            404 => Err(unavailable(
                "The gateway holds no calls yet: restart it (Home) to apply \"Ask me first\".",
            )),
            // 401: the gateway was started with another approver token (a gateway kept from an earlier session).
            401 => Err(unavailable(
                "The gateway was started by an earlier session of the app. Restart it (Home) to see its held calls.",
            )),
            n => Err(unavailable(&format!(
                "The gateway did not list its held calls (HTTP {n})."
            ))),
        })
    }

    /// `gatewayApprovals.list`: the held calls, oldest first, with the arguments as indented JSON text.
    pub(super) async fn gateway_approvals_list(&self) -> Result<Value, BridgeError> {
        // Nothing to ask the gateway when no tool is set to "Ask me first".
        if self.deps.config.get().mcp.approval_tools.is_empty() {
            return Ok(json!({ "ok": true, "enabled": false, "calls": [] }));
        }
        let list = match self.gateway_held().await? {
            Ok(l) => l,
            Err(v) => return Ok(v),
        };
        let calls: Vec<Value> = list
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "server": c.server,
                    "tool": c.tool,
                    "argumentsText": arguments_text(&c.arguments),
                    "createdAt": c.created_at,
                    "expiresAt": c.expires_at,
                })
            })
            .collect();
        Ok(json!({ "ok": true, "enabled": true, "calls": calls }))
    }

    /// Sends one decision to the gateway. Returns the answer for the window.
    async fn gateway_send_decision(&self, id: &str, decision: &str) -> Result<Value, BridgeError> {
        let (port, token) = match self.gateway_access() {
            Ok(x) => x,
            Err(v) => return Ok(v),
        };
        let body = json!({ "id": id, "decision": decision });
        let req = self.gateway_request(port, "POST", "/v1/approvals/decide", Some(body), &token);
        Ok(match self.deps.http.request(req).await {
            Ok(r) if r.status == 200 => json!({ "ok": true, "decision": decision }),
            Ok(r) if r.status == 404 => {
                json!({ "ok": false, "error": "This call is no longer waiting (it ran out of time or was answered).", "code": "E_UNAVAILABLE" })
            }
            Ok(r) => unavailable(&format!("The gateway did not take the decision (HTTP {}).", r.status)),
            Err(e) => failure(&e),
        })
    }

    /// `gatewayApprovals.decide {id, decision}`: declines a held call, or asks in the native dialog before
    /// approving it.
    pub(super) async fn gateway_approvals_decide(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(id) = field(p, "id")
            .and_then(Value::as_str)
            .filter(|s| is_held_id(s))
            .map(str::to_string)
        else {
            return Ok(json!({ "ok": false, "error": "Unknown held call.", "code": "E_BAD_REQUEST" }));
        };
        let decision = match field(p, "decision").and_then(Value::as_str) {
            Some("approve") => "approve",
            Some("decline") => "decline",
            _ => return Ok(json!({ "ok": false, "error": "Choose approve or decline.", "code": "E_BAD_REQUEST" })),
        };
        // SECURITY: the call is read again from the gateway, so the dialog shows the gateway's own record of it,
        // never text from the window (CWE-451).
        let held = match self.gateway_held().await? {
            Ok(l) => l,
            Err(v) => return Ok(v),
        };
        let Some(call) = held.into_iter().find(|c| c.id == id) else {
            return Ok(
                json!({ "ok": false, "error": "This call is no longer waiting (it ran out of time or was answered).", "code": "E_UNAVAILABLE" }),
            );
        };
        let target = utf16_prefix(&format!("{}:{}", call.server, call.tool), 200);
        let body = json!({ "id": call.id, "server": call.server, "tool": call.tool, "arguments": call.arguments });
        if decision == "decline" {
            let out = self.gateway_send_decision(&id, "decline").await?;
            if out["ok"] == true {
                self.audit(NewAuditEntry {
                    action: "gateway.decline".into(),
                    target,
                    decision: "declined".into(),
                    detail: "Held tool call declined in Activity".into(),
                    digest: request_digest("gateway.decline", Some(&body)).unwrap_or_else(|_| NO_DIGEST.into()),
                })
                .await;
            }
            return Ok(out);
        }
        // SECURITY: only the person's answer in the native dialog approves (CWE-862, NIST AC-3); the whole
        // arguments are shown, paged, never cut (NTI-69, CWE-451).
        let req = ApprovalRequest {
            action: "gateway.approve".into(),
            target,
            title: format!(
                "Let an agent run {} on {}?",
                crate::describe::quote(&call.tool, 80),
                crate::describe::quote(&call.server, 80)
            ),
            detail: vec![
                format!("Server: {}", crate::describe::quote(&call.server, 80)),
                format!("Tool: {}", crate::describe::quote(&call.tool, 80)),
                format!("Arguments: {}", crate::describe::quote(&arguments_text(&call.arguments), crate::describe::FULL)),
                "An agent asked for this call and the MCP gateway is holding it. It runs once, with exactly these arguments; any change needs a new yes.".into(),
            ],
            body,
            allow_label: Some("Run once".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        match answer.decision {
            Decision::Allowed => self.gateway_send_decision(&id, "approve").await,
            Decision::Declined => {
                // Cancel in the dialog is a no for this call: the gateway drops it, so the caller learns at once.
                let _ = self.gateway_send_decision(&id, "decline").await?;
                Ok(declined(Decision::Declined, "The call did not run."))
            }
            // No answer in time: the call keeps waiting at the gateway until its own expiry.
            Decision::Expired => Ok(declined(Decision::Expired, "The call is still waiting.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn entry(id: &str, server: &str, tool: &str, args: Value) -> Value {
        json!({"id": id, "server": server, "tool": tool, "arguments": args, "status": "pending", "created_at": 1, "expires_at": 2})
    }

    #[test]
    fn held_lists_are_checked_field_by_field() {
        let ok = json!({"approvals": [entry(ID, "fs", "rm", json!({"path": "a"}))]}).to_string();
        let list = parse_held(&ok).unwrap();
        assert_eq!((list[0].server.as_str(), list[0].tool.as_str()), ("fs", "rm"));
        assert_eq!(arguments_text(&list[0].arguments), "{\n  \"path\": \"a\"\n}");
        for bad in [
            json!({"approvals": [entry("0123", "fs", "rm", json!({}))]}),
            json!({"approvals": [entry(&ID.to_uppercase(), "fs", "rm", json!({}))]}),
            json!({"approvals": [entry(ID, "", "rm", json!({}))]}),
            json!({"approvals": [entry(ID, "fs\u{202e}x", "rm", json!({}))]}),
            json!({"approvals": [entry(ID, "fs", "r\nm", json!({}))]}),
            json!({"approvals": [entry(ID, "fs", &"x".repeat(201), json!({}))]}),
            json!({"approvals": [entry(ID, "fs", "rm", json!([1]))]}),
            json!({"approvals": [{"id": ID, "server": "fs", "tool": "rm", "arguments": {}, "status": "approved", "created_at": 1, "expires_at": 2}]}),
            json!({"approvals": (0..17).map(|_| entry(ID, "fs", "rm", json!({}))).collect::<Vec<_>>()}),
            json!({"approvals": "x"}),
            json!([]),
        ] {
            assert!(parse_held(&bad.to_string()).is_none(), "{bad}");
        }
        assert!(parse_held("not json").is_none());
        assert!(is_held_id(ID) && !is_held_id("../x") && !is_held_id(&format!("{ID}0")));
    }

    /// NTI-86: the list the REAL MCP gateway returns parses field by field. Run by
    /// scripts/research/nti86_real_gateway_check.mjs, which holds two calls at a real gateway and saves its answer to
    /// the file named by NEXUS_REAL_GATEWAY_APPROVALS (no token is in that file).
    #[test]
    #[ignore = "needs a list saved from the real MCP gateway (scripts/research/nti86_real_gateway_check.mjs)"]
    fn a_list_from_the_real_gateway_parses() {
        let path = std::env::var("NEXUS_REAL_GATEWAY_APPROVALS").expect("NEXUS_REAL_GATEWAY_APPROVALS names the file");
        let text = std::fs::read_to_string(path).expect("the saved list can be read");
        let held = parse_held(&text).expect("the real gateway's list parses");
        assert_eq!(held.len(), 2, "both held calls are listed");
        assert!(held
            .iter()
            .all(|h| h.server == "fixture" && h.tool == "echo_read" && is_held_id(&h.id)));
        let long = arguments_text(&held[0].arguments);
        assert!(
            long.contains(&"~".repeat(3000)) && long.contains("ünïcødé ✓"),
            "whole arguments, as sent"
        );
        // The gateway holds a call for five minutes (APPROVAL_TTL_MS); the desktop shows "stops waiting in N min".
        assert!(held.iter().all(|h| h.expires_at - h.created_at == 300_000.0));
    }
}
