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
//! NTI-103: `nexus-proxy` holds calls of its own while its approval gate is on (`NEXUS_MCP_NX_EXEC=1`, off in a proxy
//! that NEXUS Desktop starts). They come from `/v1/nexus/mcp/approvals` with the proxy's own approver token and are
//! listed and answered the same way. Each list is read by itself: when one cannot be read, the calls of the other are
//! still shown, together with what is missing.
//! It also finishes the calls that the person starts from this window (`answer_held`, used by `proxy.call` for
//! `toolsExecute` and `workflowsExecute`). Such a call is held like any other, but nobody would send it again, so the
//! shell answers the gateway and sends it again itself:
//! - a single tool call: the native dialog has just shown this tool and its whole arguments and the person pressed
//!   "Run once". That yes counts when the gateway's own record is the same call; otherwise the dialog asks again;
//! - a workflow step: the dialog of the workflow names the tools but not their arguments, so every held step gets
//!   its own dialog. The steps before it have run; the shell then sends the remaining steps.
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
//! - One yes for one call, also for the window's own calls: the arguments of the gateway's record are compared with
//!   the ones the person saw, value by value, before the shell approves without a second question (CWE-367,
//!   CWE-863). The window gets no way to say "already confirmed": the comparison uses only what the shell itself
//!   put in the dialog.
//! - Separation of duties (NIST AC-5): the approver token is a different CSPRNG secret from the gateway token the
//!   proxy uses to call tools, so a caller cannot approve its own call; it stays in the shell (CWE-522).
//! - An approver token goes only to a service that this app started (or proved to be its own child of the last
//!   session). Any program can listen on the port of a service that was started elsewhere, so that one never gets
//!   it; the window is told why its calls cannot be shown (CWE-522, CWE-346).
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

/// The id of a call that the gateway holds, from one tool result of the proxy; None for every other result.
/// @param result a `ToolExecuteResponse` (untrusted: a local service, still checked).
fn held_id(result: &Value) -> Option<String> {
    let held = result.get("success") == Some(&Value::Bool(false))
        && result.get("error").and_then(Value::as_str) == Some("approval_required");
    let id = result.get("approval_id").and_then(Value::as_str)?;
    (held && is_held_id(id)).then(|| id.to_string())
}

/// Which service holds a pending call (NTI-86 gateway, NTI-103 proxy MCP-NX gate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeldSource {
    Gateway,
    Proxy,
}

impl HeldSource {
    /// The holder's name inside a sentence.
    fn name(self) -> &'static str {
        match self {
            HeldSource::Gateway => "MCP gateway",
            HeldSource::Proxy => "proxy",
        }
    }

    /// Writes the approval into a tool call or a workflow step that is sent again. Each holder reads its own field,
    /// so the approval of one is never taken for that of the other.
    fn put_approval(self, call: &mut Value, id: &str) {
        match self {
            HeldSource::Gateway => call["approval_id"] = json!(id),
            HeldSource::Proxy => call["mcp_nx_approval"] = json!({ "id": id }),
        }
    }
}

/// Who waits for a held call, and so what the dialog says about it.
enum HeldFor {
    /// An agent asked for it; it sends the call again itself.
    Agent,
    /// The person's own tool run, whose record at the gateway is not the call the first dialog showed.
    Changed,
    /// Step `.0` (from 1) of the workflow the person started.
    Step(usize),
}

/// Puts the answer of the last part of a workflow and the results of the parts before it into one answer.
/// @param answer the proxy's last answer; its step numbers count from the first step of that part.
/// @param done results of the steps that ran in earlier parts, in order.
/// @param stopped why the run ends before the next step (a whole sentence); that step has no result then, so the
/// window shows it as not run.
fn join_runs(mut answer: Value, done: Vec<Value>, stopped: Option<String>) -> Value {
    let before = done.len();
    let data = &mut answer["data"];
    if let Some(why) = stopped {
        data["status"] = json!("paused");
        data["completed_steps"] = json!(before);
        data["paused_at_step"] = json!(before);
        data["error"] = json!(why);
        data["results"] = json!(done);
        return answer;
    }
    if before > 0 {
        for key in ["completed_steps", "paused_at_step"] {
            if let Some(n) = data[key].as_u64() {
                data[key] = json!(n + before as u64);
            }
        }
        let mut all = done;
        all.extend(data["results"].as_array().cloned().unwrap_or_default());
        data["results"] = json!(all);
    }
    answer
}

/// The dialog for one held call, built from its holder's own record of it.
/// Security: the whole arguments are shown, paged, never cut (NTI-69, CWE-451).
fn held_question(source: HeldSource, call: &HeldCall, who: &HeldFor) -> ApprovalRequest {
    use crate::describe::{quote, FULL};
    let (tool, server) = (quote(&call.tool, 80), quote(&call.server, 80));
    let (holder, once) = (source.name(), "It runs once, with exactly these arguments");
    let (title, why) = match who {
        HeldFor::Agent => (
            format!("Let an agent run {tool} on {server}?"),
            format!("An agent asked for this call and the {holder} is holding it. {once}; any change needs a new yes."),
        ),
        HeldFor::Changed => (
            format!("Run {tool} on {server}?"),
            format!("The {holder}'s record of this call is not the same as the one you just confirmed, so please check it again. {once}."),
        ),
        HeldFor::Step(n) => (
            format!("Run step {n}, {tool} on {server}?"),
            match source {
                HeldSource::Gateway => format!("Step {n} of your workflow uses a tool that is set to \"Ask me first\". {once}. If you cancel, the workflow stops here."),
                HeldSource::Proxy => format!("Step {n} of your workflow may write or delete, and the proxy asks before every such call. {once}. If you cancel, the workflow stops here."),
            },
        ),
    };
    ApprovalRequest {
        action: "gateway.approve".into(),
        target: held_target(call),
        title,
        detail: vec![
            format!("Server: {server}"),
            format!("Tool: {tool}"),
            format!("Arguments: {}", quote(&arguments_text(&call.arguments), FULL)),
            why,
        ],
        body: held_body(call),
        allow_label: Some("Run once".into()),
    }
}

/// `server:tool` for the activity log.
fn held_target(call: &HeldCall) -> String {
    utf16_prefix(&format!("{}:{}", call.server, call.tool), 200)
}

/// The call as the digest of the activity log covers it.
fn held_body(call: &HeldCall) -> Value {
    json!({ "id": call.id, "server": call.server, "tool": call.tool, "arguments": call.arguments })
}

/// Text of an answer for the window that is not `ok`.
fn error_text(v: &Value) -> String {
    v.get("error").and_then(Value::as_str).unwrap_or("no answer").to_string()
}

fn unavailable(msg: &str) -> Value {
    json!({ "ok": false, "error": msg, "code": "E_UNAVAILABLE" })
}

/// Why the shell does not show or answer the calls of a service that it did not start, and what the person can do.
fn not_our_service(source: HeldSource, port: u16) -> Value {
    let next = match source {
        HeldSource::Gateway => "Stop that program, then start the MCP gateway on Home.",
        // Not "start it on Home": the app starts its proxy without the approval gate, so nothing would be held then.
        HeldSource::Proxy => "Answer them where that proxy was started, with its own approver token.",
    };
    unavailable(&format!(
        "The {} on port {port} was not started by NEXUS Desktop, so the app does not send it the secret for approvals and cannot show or answer the calls it holds. {next}",
        source.name()
    ))
}

/// The answer when a holder could not be asked at all: which one, and why.
fn not_read(source: HeldSource, e: &BridgeError) -> Value {
    let message = format!("The calls that the {} holds could not be read: {}", source.name(), e.message);
    json!({ "ok": false, "error": message, "code": e.code.as_str() })
}

/// One answer for all lists that could not be read; a single one keeps its own code.
fn all_problems(mut problems: Vec<Value>) -> Value {
    if problems.len() == 1 {
        return problems.remove(0);
    }
    unavailable(&problems.iter().map(error_text).collect::<Vec<_>>().join(" "))
}

impl Bridge {
    /// Builds one request to the approval routes of a holder.
    /// @param token the approver token of a service that this app started; None for a request without a secret.
    pub(super) fn approvals_request(
        &self,
        port: u16,
        method: &'static str,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> HttpRequest {
        let mut req = HttpRequest::new(port, method, path, body);
        req.timeout = GATEWAY_TIMEOUT;
        req.max_bytes = MAX_LIST_BYTES;
        if let Some(token) = token {
            // SECURITY: the approver token is added here by the shell and never leaves it (CWE-522, NIST AC-5).
            req.headers = vec![("authorization".to_string(), format!("Bearer {token}"))];
        }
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
        // SECURITY: any program may answer on the port of a service that the app did not start (CWE-522, CWE-346).
        if !svc.state.is_own() {
            return Err(not_our_service(HeldSource::Gateway, svc.port));
        }
        let Some(token) = self.deps.services.approver_token() else {
            return Err(unavailable(
                "This version of NEXUS Desktop cannot read the gateway's held calls.",
            ));
        };
        Ok((svc.port, token))
    }

    /// The proxy's port and its approver token, or the answer that explains why its held calls cannot be answered.
    fn proxy_access(&self) -> Result<(u16, String), Value> {
        let svc = self.service(ServiceId::Proxy);
        if !svc.state.is_up() {
            return Err(unavailable("The proxy is not running."));
        }
        // SECURITY: the same rule as for the gateway (CWE-522, CWE-346).
        if !svc.state.is_own() {
            return Err(not_our_service(HeldSource::Proxy, svc.port));
        }
        let Some(token) = self.deps.services.proxy_approver_token() else {
            return Err(unavailable(
                "This version of NEXUS Desktop cannot answer the calls that the proxy holds.",
            ));
        };
        Ok((svc.port, token))
    }

    /// Reads the held calls from the gateway.
    /// @returns the calls, or the answer for the window that says why they could not be read.
    async fn gateway_held(&self) -> Result<Vec<HeldCall>, Value> {
        let (port, token) = self.gateway_access()?;
        let req = self.approvals_request(port, "GET", "/v1/approvals", None, Some(&token));
        let reply = self.deps.http.request(req).await.map_err(|e| not_read(HeldSource::Gateway, &e))?;
        match reply.status {
            200 => parse_held(&reply.text)
                .ok_or_else(|| unavailable("The gateway's list of held calls could not be read.")),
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
        }
    }

    /// Reads the held calls from `nexus-proxy`'s MCP-NX approvals route (NTI-103).
    /// @returns None when there is nothing to read: the proxy is stopped, or its approval gate is off (`404`). The gate
    /// is off in every proxy that this app starts, because the app has no setting for it.
    async fn proxy_held(&self) -> Result<Option<Vec<HeldCall>>, Value> {
        let svc = self.service(ServiceId::Proxy);
        if !svc.state.is_up() {
            return Ok(None);
        }
        // SECURITY: a proxy that this app did not start is asked without the token, only to learn whether its gate is
        // on. Whatever else it answers is not used (CWE-522, CWE-346).
        let own = svc.state.is_own();
        let token = if own { self.deps.services.proxy_approver_token() } else { None };
        if own && token.is_none() {
            return Ok(None);
        }
        let req = self.approvals_request(svc.port, "GET", "/v1/nexus/mcp/approvals", None, token.as_deref());
        let reply = self.deps.http.request(req).await.map_err(|e| not_read(HeldSource::Proxy, &e))?;
        match reply.status {
            401 if !own => Err(not_our_service(HeldSource::Proxy, svc.port)),
            _ if !own => Ok(None),
            200 => match parse_held(&reply.text) {
                Some(list) => Ok(Some(list)),
                None => Err(unavailable("The proxy's list of held calls could not be read.")),
            },
            403 | 404 => Ok(None),
            401 => Err(unavailable(
                "The proxy was started by an earlier session of the app, so its held calls cannot be shown or answered. Restart it on Home; calls that wait in it are lost then.",
            )),
            n => Err(unavailable(&format!("The proxy did not list its held calls (HTTP {n})."))),
        }
    }

    /// `gatewayApprovals.list`: the held calls from the gateway (NTI-86) and the proxy's own gate (NTI-103), oldest
    /// first, with the arguments as indented JSON text.
    /// @returns `calls` with every call that could be read, and `problem` with the reason when one of the two lists
    /// could not be read; an error only when no list could be read. `enabled` is false while neither holds calls.
    pub(super) async fn gateway_approvals_list(&self) -> Result<Value, BridgeError> {
        let mut read: Vec<Vec<HeldCall>> = Vec::new();
        let mut problems: Vec<Value> = Vec::new();
        if !self.deps.config.get().mcp.approval_tools.is_empty() {
            match self.gateway_held().await {
                Ok(list) => read.push(list),
                Err(v) => problems.push(v),
            }
        }
        match self.proxy_held().await {
            Ok(list) => read.extend(list),
            Err(v) => problems.push(v),
        }
        if read.is_empty() {
            return Ok(if problems.is_empty() {
                json!({ "ok": true, "enabled": false, "calls": [] })
            } else {
                all_problems(problems)
            });
        }
        let mut list: Vec<HeldCall> = read.into_iter().flatten().collect();
        list.sort_by(|a, b| a.created_at.total_cmp(&b.created_at));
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
        let mut answer = json!({ "ok": true, "enabled": true, "calls": calls });
        // SECURITY: a list with a part missing says so; it must not read as "nothing is waiting" (CWE-451).
        if !problems.is_empty() {
            answer["problem"] = json!(error_text(&all_problems(problems)));
        }
        Ok(answer)
    }

    /// Sends one decision to the gateway or proxy MCP-NX approvals route. Returns the answer for the window.
    /// SECURITY: never forwards a released signed card back to the window (NTI-103, NIST AC-5).
    async fn gateway_send_decision(&self, source: HeldSource, id: &str, decision: &str) -> Result<Value, BridgeError> {
        let (access, path) = match source {
            HeldSource::Gateway => (self.gateway_access(), "/v1/approvals/decide"),
            HeldSource::Proxy => (self.proxy_access(), "/v1/nexus/mcp/approvals/decide"),
        };
        let (port, token) = match access {
            Ok(x) => x,
            Err(v) => return Ok(v),
        };
        let body = json!({ "id": id, "decision": decision });
        let req = self.approvals_request(port, "POST", path, Some(body), Some(&token));
        Ok(match self.deps.http.request(req).await {
            Ok(r) if r.status == 200 => json!({ "ok": true, "decision": decision }),
            Ok(r) if r.status == 404 => {
                json!({ "ok": false, "error": "This call is no longer waiting (it ran out of time or was answered).", "code": "E_UNAVAILABLE" })
            }
            Ok(r) => unavailable(&format!("The {} did not take the decision (HTTP {}).", source.name(), r.status)),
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
        let (source, call) = match self.held_call(&id).await {
            Ok(x) => x,
            Err(v) => return Ok(v),
        };
        if decision == "decline" {
            let out = self.gateway_send_decision(source, &id, "decline").await?;
            if out["ok"] == true {
                self.audit(NewAuditEntry {
                    action: "gateway.decline".into(),
                    target: held_target(&call),
                    decision: "declined".into(),
                    detail: "Held tool call declined in Activity".into(),
                    digest: request_digest("gateway.decline", Some(&held_body(&call))).unwrap_or_else(|_| NO_DIGEST.into()),
                })
                .await;
            }
            return Ok(out);
        }
        // SECURITY: only the person's answer in the native dialog approves (CWE-862, NIST AC-3).
        let answer = self.deps.approvals.request(&held_question(source, &call, &HeldFor::Agent)).await?;
        match answer.decision {
            Decision::Allowed => self.gateway_send_decision(source, &id, "approve").await,
            Decision::Declined => {
                // Cancel in the dialog is a no for this call: the holder drops it, so the caller learns at once.
                let _ = self.gateway_send_decision(source, &id, "decline").await?;
                Ok(declined(Decision::Declined, "The call did not run."))
            }
            // No answer in time: the call keeps waiting until its own expiry.
            Decision::Expired => Ok(declined(Decision::Expired, "The call is still waiting.")),
        }
    }

    /// Reads one held call from the gateway (NTI-86) or proxy MCP-NX gate (NTI-103).
    /// @returns the call with its holder, or the answer for the window: a list that could not be read is named there,
    /// because the call may still wait in it.
    /// SECURITY: a dialog shows the holder's own record of the call, never text from the window or caller
    /// (CWE-451).
    async fn held_call(&self, id: &str) -> Result<(HeldSource, HeldCall), Value> {
        let mut problems: Vec<Value> = Vec::new();
        if !self.deps.config.get().mcp.approval_tools.is_empty() {
            match self.gateway_held().await {
                Ok(list) => {
                    if let Some(c) = list.into_iter().find(|c| c.id == id) {
                        return Ok((HeldSource::Gateway, c));
                    }
                }
                Err(v) => problems.push(v),
            }
        }
        match self.proxy_held().await {
            Ok(list) => {
                if let Some(c) = list.into_iter().flatten().find(|c| c.id == id) {
                    return Ok((HeldSource::Proxy, c));
                }
            }
            Err(v) => problems.push(v),
        }
        Err(if problems.is_empty() {
            unavailable("This call is no longer waiting (it ran out of time or was answered).")
        } else {
            all_problems(problems)
        })
    }

    /// Asks about a held call of the person's own run and tells its holder the answer.
    /// @returns Ok(Ok(())) when the call may run once, Ok(Err(answer)) with the reason for the window otherwise.
    async fn ask_held(&self, source: HeldSource, call: &HeldCall, who: &HeldFor) -> Result<Result<(), Value>, BridgeError> {
        let decision = self.deps.approvals.request(&held_question(source, call, who)).await?.decision;
        if decision != Decision::Allowed {
            // Nobody sends this call again, so it leaves the pending list also when no answer came in time.
            let _ = self.gateway_send_decision(source, &call.id, "decline").await?;
            return Ok(Err(declined(decision, "The call did not run.")));
        }
        let sent = self.gateway_send_decision(source, &call.id, "approve").await?;
        Ok(if sent["ok"] == true { Ok(()) } else { Err(sent) })
    }

    /// Finishes a call of this window that the gateway or the proxy held (see the file header).
    /// @param action the proxy action; every action but `toolsExecute` and `workflowsExecute` is passed through.
    /// @param call the request that was sent, after the person's yes in the native dialog.
    /// @param port the proxy's port.
    /// @param answer the proxy's answer to it, `{ok: true, data, headers}`.
    /// @returns the final answer, or the text for the activity log with the refusal for the window.
    pub(super) async fn answer_held(
        &self,
        action: &str,
        call: &crate::endpoints::EndpointCall,
        port: u16,
        answer: Value,
    ) -> Result<Exchange, BridgeError> {
        let Some(body) = call.body.as_ref().filter(|b| b.is_object()) else {
            return Ok(Ok(answer));
        };
        let send = |body: Value| async move {
            let mut req = HttpRequest::new(port, call.method, call.path.clone(), Some(body));
            req.timeout = Duration::from_millis(LONG_CALL_TIMEOUT_MS);
            // The first try carried the proxy's token (if one is saved), so the repeat needs it too.
            self.add_proxy_token(&mut req).await;
            self.exchange("proxy.held", req).await
        };
        match action {
            "toolsExecute" => {
                let Some(id) = held_id(&answer["data"]) else {
                    return Ok(Ok(answer));
                };
                let not_run = |v: Value| {
                    let message = format!("This call was held for your approval, so it did not run. {}", error_text(&v));
                    let mut v = v;
                    v["error"] = json!(message);
                    Ok(Err((message, v)))
                };
                let (source, held) = match self.held_call(&id).await {
                    Ok(c) => c,
                    Err(v) => return not_run(v),
                };
                // SECURITY: the person's yes in the first dialog covers this call only when the holder's record is
                // the same tool with the same arguments; anything else is asked again (CWE-367, CWE-863).
                let same = body.get("tool_name").and_then(Value::as_str) == Some(format!("{}:{}", held.server, held.tool).as_str())
                    && body.get("args") == Some(&held.arguments);
                if same {
                    let sent = self.gateway_send_decision(source, &id, "approve").await?;
                    if sent["ok"] != true {
                        return not_run(sent);
                    }
                    self.audit(NewAuditEntry {
                        action: "gateway.approve".into(),
                        target: held_target(&held),
                        decision: "allowed".into(),
                        detail: "The same call was confirmed in the dialog just before".into(),
                        digest: request_digest("gateway.approve", Some(&held_body(&held))).unwrap_or_else(|_| NO_DIGEST.into()),
                    })
                    .await;
                } else if let Err(v) = self.ask_held(source, &held, &HeldFor::Changed).await? {
                    return not_run(v);
                }
                let mut again = body.clone();
                source.put_approval(&mut again, &id);
                Ok(send(again).await)
            }
            "workflowsExecute" => {
                let steps = body.get("steps").and_then(Value::as_array).cloned().unwrap_or_default();
                let mut answer = answer;
                // Results of the steps that ran in earlier parts; `done.len()` steps are behind us.
                let mut done: Vec<Value> = Vec::new();
                let mut approved = None;
                loop {
                    let results = answer["data"]["results"].as_array().cloned().unwrap_or_default();
                    let held = answer["data"]["paused_at_step"].as_u64().and_then(|at| {
                        let at = usize::try_from(at).ok()?;
                        Some((at, held_id(results.get(at)?)?))
                    });
                    // Finished, failed, paused for another reason, or an answer that does not fit the steps we sent.
                    let Some((at, id)) = held.filter(|(at, _)| done.len() + at < steps.len()) else {
                        return Ok(Ok(join_runs(answer, done, None)));
                    };
                    done.extend(results.into_iter().take(at));
                    let step = done.len();
                    let asked = if approved == Some(step) {
                        // The approved call was held again: asking on would never end.
                        Err("It was held again, because the service did not accept the approval.".to_string())
                    } else {
                        match self.held_call(&id).await {
                            Ok((source, call)) => match self.ask_held(source, &call, &HeldFor::Step(step + 1)).await? {
                                Ok(()) => Ok(source),
                                Err(v) => Err(error_text(&v)),
                            },
                            Err(v) => Err(error_text(&v)),
                        }
                    };
                    let source = match asked {
                        Ok(source) => source,
                        Err(why) => {
                            let why = format!("Step {} did not run: it was held for your approval. {why}", step + 1);
                            return Ok(Ok(join_runs(answer, done, Some(why))));
                        }
                    };
                    // The steps before this one have run; only the rest is sent, with the approval on its first step.
                    approved = Some(step);
                    let mut rest = steps[step..].to_vec();
                    source.put_approval(&mut rest[0], &id);
                    let mut again = body.clone();
                    again["steps"] = json!(rest);
                    match send(again).await {
                        Ok(next) => answer = next,
                        Err((why, _)) => {
                            // The approved step was sent, so it is not claimed that it did not run (CWE-451).
                            let why = format!("There is no answer for step {} and later, so step {0} may have run. {why}", step + 1);
                            return Ok(Ok(join_runs(answer, done, Some(why))));
                        }
                    }
                }
            }
            _ => Ok(Ok(answer)),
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
