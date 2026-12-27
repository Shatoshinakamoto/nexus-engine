//! File: claude-rust/core/src/browse_requests_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: NTI-110, browser runs that an agent asks for. An agent (the `nexus` terminal agent, or any client of the
//! proxy's tools) can only put a request in the proxy's list (nexus-proxy `mcp_nx::browser_requests`). This module
//! shows that list in Tools › Browser agent, turns one request into a checked start plan, and tells the proxy what
//! became of it, so that the agent gets its answer. Bridge methods:
//! - `browse.requests`: the requests that wait for the person;
//! - `browse.decline {id}`: the person says no to one request (always allowed: a no is safe);
//! - `browse.start {requestId, model?, maxSteps?, maxMinutes?, readMenus?}` (browse_bridge.rs) starts one after the
//!   native dialog.
//!
//! Inputs: window payloads (untrusted: an id and three options); the proxy's list (local, but its texts were written by
//! an agent that may have read a hostile page). Outputs: checked requests; state changes for the proxy. Never the
//! approver token.
//!
//! Security controls:
//! - An agent's request starts nothing (CWE-862, NIST AC-3, OWASP LLM06): the run needs the person's "Start" in the
//!   native dialog, which says that an agent asked and that the answer goes back to it (NIST AU-2, CWE-359).
//! - What the dialog shows is what the agent asked for and what runs: the window sends only the id, and the shell reads
//!   the task and the page from the proxy's own list (CWE-345, CWE-451). One yes is one run: the proxy takes a request
//!   as started once (CWE-294).
//! - The run may visit the start page's site only (NIST AC-6): its name and its `www.` twin, or, for `localhost`, that
//!   one port of this computer. Everything is checked again by `check_start` and by the browser's egress rules
//!   (CWE-918).
//! - The approver token is a secret between shell and proxy (NIST AC-5, CWE-522). The list is size-capped and checked
//!   field by field; one bad entry refuses the list (CWE-20, CWE-400).
//! - The answer, the reason the run ended and three counts go back to the agent; no visited pages, no steps, no typed
//!   values (CWE-359).
//!
//! Dependencies: crate::http (loopback client), serde_json, url.

use super::*;

/// Most requests read (the proxy keeps 16, of which 4 wait).
const MAX_REQUESTS: usize = 16;
/// Largest list answer read.
const MAX_LIST_BYTES: usize = 128 * 1024;
/// Longest task accepted, in characters (the proxy's own limit).
const MAX_TASK_CHARS: usize = 4_000;
/// Longest start address accepted, in characters.
const MAX_URL_CHARS: usize = 2_048;
/// The proxy's routes for the shell.
const LIST_PATH: &str = "/v1/nexus/browser-agent/requests";
const UPDATE_PATH: &str = "/v1/nexus/browser-agent/requests/update";

/// One waiting request, after the checks in [`parse_requests`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AgentRequest {
    pub id: String,
    pub task: String,
    pub start_url: String,
    /// Milliseconds since 1970 after which the proxy drops the request.
    pub expires_at: f64,
}

/// Reads the proxy's list. `None` when anything in it has the wrong form (CWE-20).
pub(crate) fn parse_requests(text: &str) -> Option<Vec<AgentRequest>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let list = v.get("requests")?.as_array()?;
    if list.len() > MAX_REQUESTS {
        return None;
    }
    list.iter()
        .map(|e| {
            let text = |k: &str, max: usize| {
                e.get(k)
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty() && s.chars().count() <= max)
                    .map(str::to_string)
            };
            Some(AgentRequest {
                id: text("id", 32).filter(|i| super::gateway_approvals_bridge::is_held_id(i))?,
                task: text("task", MAX_TASK_CHARS)?,
                start_url: text("start_url", MAX_URL_CHARS).filter(|u| Url::parse(u).is_ok())?,
                expires_at: e.get("expires_at").and_then(Value::as_f64).filter(|t| *t >= 0.0)?,
            })
        })
        .collect()
}

/// The `browse.start` payload for an agent's request: task and page from the request, the options from the window.
///
/// The sites are the start page's name and its `www.` twin (most sites send one to the other). `localhost` gets exactly
/// the port of the address, so an agent that builds a page can have it looked at.
///
/// # Errors
/// A plain-words reason, for an address without a site name or a field that the window may not send with a request.
///
/// # Security
/// SECURITY: a task, a site or a private address in the window's payload is refused, so a page in the window cannot put
/// its own words under an agent's request (CWE-345). The result still goes through `check_start`.
pub(crate) fn start_payload(r: &AgentRequest, p: &Value) -> Result<Value, &'static str> {
    const OPTIONS: [&str; 4] = ["model", "maxSteps", "maxMinutes", "readMenus"];
    let sent = p.as_object().ok_or("Send the request's id.")?;
    if sent.keys().any(|k| k != "requestId" && !OPTIONS.contains(&k.as_str())) {
        return Err("Unknown field in the request.");
    }
    let url = Url::parse(&r.start_url).map_err(|_| "The agent's request has no usable start page.")?;
    let host = url
        .domain()
        .ok_or("The agent's request has no usable start page.")?
        .to_string();
    let mut out = json!({
        "task": r.task,
        "startUrl": r.start_url,
        "allowHttp": url.scheme() == "http",
    });
    if host == "localhost" {
        let port = url.port_or_known_default().unwrap_or(80);
        // SECURITY: this computer's own loopback address and the one port the person sees in the dialog (CWE-918).
        out["private"] = json!([{ "host": "localhost", "address": format!("127.0.0.1:{port}") }]);
        out["hosts"] = json!([host]);
    } else {
        let twin = match host.strip_prefix("www.") {
            Some(bare) => bare.to_string(),
            None => format!("www.{host}"),
        };
        // `www.example` without a second dot would leave a twin that is no site name.
        out["hosts"] = if twin.contains('.') {
            json!([host, twin])
        } else {
            json!([host])
        };
    }
    for k in OPTIONS {
        if let Some(v) = sent.get(k) {
            out[k] = v.clone();
        }
    }
    Ok(out)
}

/// What goes back to the agent about an ended run: the answer, the reason it ended and three counts (CWE-359).
pub(crate) fn outcome(run: &Value) -> Value {
    let report = &run["report"];
    json!({
        "answer": report["answer"].as_str(),
        "stop": report["stop"].as_str().unwrap_or(""),
        "steps": report["steps"].as_array().map_or(0, Vec::len),
        "approvals_asked": run["approvalsAsked"].as_u64().unwrap_or(0),
        "approvals_allowed": run["approvalsAllowed"].as_u64().unwrap_or(0),
    })
}

fn unavailable(msg: &str) -> Value {
    json!({ "ok": false, "error": msg, "code": "E_UNAVAILABLE" })
}

impl Bridge {
    /// One call to the proxy's shell-only routes. Returns status and text, or the answer that explains why not.
    async fn requests_call(
        &self,
        method: &'static str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, String), Value> {
        let svc = self.service(ServiceId::Proxy);
        if !svc.state.is_up() {
            return Err(unavailable("The NEXUS proxy is not running. Start it on Home first."));
        }
        // SECURITY: any program may answer on the port of a service that the app did not start, so it never gets the
        // approver token (CWE-522, CWE-346).
        if !svc.state.is_own() {
            return Err(unavailable(
                "The proxy on this port was not started by NEXUS Desktop, so the app does not send it the secret for \
                 agents' requests. Stop that program, then start the proxy on Home.",
            ));
        }
        let Some(token) = self.deps.services.proxy_approver_token() else {
            return Err(unavailable(
                "This version of NEXUS Desktop cannot read the agents' requests.",
            ));
        };
        let mut req = self.approvals_request(svc.port, method, path, body, Some(&token));
        req.max_bytes = MAX_LIST_BYTES;
        match self.deps.http.request(req).await {
            Ok(r) => Ok((r.status, r.text)),
            Err(e) => Err(failure(&e)),
        }
    }

    /// The waiting requests, or the answer that explains why they cannot be read.
    async fn agent_requests(&self) -> Result<Vec<AgentRequest>, Value> {
        let (status, text) = self.requests_call("GET", LIST_PATH, None).await?;
        match status {
            200 => {
                parse_requests(&text).ok_or_else(|| unavailable("The proxy's list of browser requests could not be read."))
            }
            // The proxy was started before the switch was turned on.
            404 => Err(unavailable("Restart the NEXUS proxy on Home so that agents can ask.")),
            401 | 403 => Err(unavailable(
                "The proxy was started by an earlier session of the app. Restart it on Home to see what agents ask for.",
            )),
            n => Err(unavailable(&format!("The proxy did not list the browser requests (HTTP {n})."))),
        }
    }

    /// One waiting request by its id, read fresh from the proxy.
    pub(super) async fn agent_request(&self, id: &Value) -> Result<AgentRequest, Value> {
        if !self.deps.config.get().agent_browser_runs {
            return Err(unavailable("Agents may not ask for browser runs. Switch it on first."));
        }
        let id = id.as_str().unwrap_or("");
        self.agent_requests()
            .await?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| unavailable("This request ran out or was answered already."))
    }

    /// Tells the proxy what became of a request. False when the proxy did not take it: the request is gone, was
    /// answered already, or the proxy stopped.
    pub(super) async fn tell_agent(&self, id: &str, state: &str, details: Value) -> bool {
        let mut body = json!({ "id": id, "state": state });
        if let (Some(b), Value::Object(d)) = (body.as_object_mut(), details) {
            b.extend(d);
        }
        matches!(self.requests_call("POST", UPDATE_PATH, Some(body)).await, Ok((200, _)))
    }

    /// `browse.requests`: what agents ask for, oldest first; `enabled` is the setting.
    pub(super) async fn browse_requests(&self) -> Result<Value, BridgeError> {
        if !self.deps.config.get().agent_browser_runs {
            return Ok(json!({ "ok": true, "enabled": false, "requests": [] }));
        }
        let list = match self.agent_requests().await {
            Ok(l) => l,
            Err(v) => return Ok(v),
        };
        // SECURITY: agent-written text is cleaned like a dialog line, so it cannot reorder or hide words (CWE-451).
        let list: Vec<Value> = list
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "task": crate::describe::quote(&r.task, crate::describe::FULL),
                    "startUrl": crate::describe::quote(&r.start_url, crate::describe::FULL),
                    "expiresAt": r.expires_at,
                })
            })
            .collect();
        Ok(json!({ "ok": true, "enabled": true, "requests": list }))
    }

    /// `browse.decline {id}`: the person's no to one request. It grants nothing, so it needs no native dialog; it is
    /// recorded in the activity log with the site, never with the task's words (NIST AU-2, CWE-532).
    pub(super) async fn browse_decline(&self, p: &Value) -> Result<Value, BridgeError> {
        let r = match self.agent_request(field(p, "id").unwrap_or(&Value::Null)).await {
            Ok(r) => r,
            Err(v) => return Ok(v),
        };
        if !self.tell_agent(&r.id, "declined", Value::Null).await {
            return Ok(unavailable("This request ran out or was answered already."));
        }
        let body = json!({ "requestId": r.id, "task": r.task, "startUrl": r.start_url });
        self.audit(NewAuditEntry {
            action: "browse.decline".into(),
            target: utf16_prefix(&super::browse_bridge::site_of(&r.start_url), 200),
            decision: "declined".into(),
            detail: "An agent's browser request declined in Tools".into(),
            digest: request_digest("browse.decline", Some(&body)).unwrap_or_else(|_| NO_DIGEST.into()),
        })
        .await;
        Ok(json!({ "ok": true }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn request(url: &str) -> AgentRequest {
        AgentRequest {
            id: ID.into(),
            task: "Read the hours".into(),
            start_url: url.into(),
            expires_at: 5.0,
        }
    }

    #[test]
    fn the_proxys_list_is_checked_field_by_field() {
        let entry = |id: &str, task: &str, url: &str| json!({"id": id, "task": task, "start_url": url, "created_at": 1, "expires_at": 5});
        let list = |e: Vec<Value>| json!({"count": e.len(), "requests": e}).to_string();
        let ok = parse_requests(&list(vec![entry(ID, "Read the hours", "https://a.example/")])).unwrap();
        assert_eq!(ok, vec![request("https://a.example/")]);
        assert_eq!(parse_requests("{\"requests\":[]}"), Some(vec![]));
        for bad in [
            "[]".to_string(),
            "not json".to_string(),
            list(vec![entry("../x", "t", "https://a.example/")]),
            list(vec![entry(ID, " ", "https://a.example/")]),
            list(vec![entry(ID, &"x".repeat(MAX_TASK_CHARS + 1), "https://a.example/")]),
            list(vec![entry(ID, "t", "no address")]),
            list(vec![json!({"id": ID, "task": "t", "start_url": "https://a.example/"})]),
            list(vec![entry(ID, "t", "https://a.example/"); MAX_REQUESTS + 1]),
        ] {
            assert_eq!(parse_requests(&bad), None, "{bad}");
        }
    }

    #[test]
    fn a_request_becomes_a_plan_for_its_own_site_only() {
        let plan = |url: &str, p: Value| {
            start_payload(&request(url), &p).and_then(|v| super::super::browse_bridge::check_start(&v))
        };
        let id = json!({"requestId": ID});
        let a = plan("https://shop.example/hours?day=6", id.clone()).unwrap();
        assert_eq!(
            (a.task.as_str(), a.hosts),
            (
                "Read the hours",
                vec!["shop.example".to_string(), "www.shop.example".into()]
            )
        );
        assert_eq!(a.start_url.as_deref(), Some("https://shop.example/hours?day=6"));
        assert!(!a.allow_http && a.private.is_empty() && a.read_menus);
        let b = plan(
            "https://www.shop.example/",
            json!({"requestId": ID, "model": "m-1", "maxSteps": 7, "maxMinutes": 40, "readMenus": false}),
        )
        .unwrap();
        assert_eq!(b.hosts, vec!["www.shop.example".to_string(), "shop.example".into()]);
        assert_eq!(
            (b.model.as_deref(), b.max_steps, b.max_minutes, b.read_menus),
            (Some("m-1"), 7, 40, false)
        );
        assert_eq!(
            plan("https://www.example/", id.clone()).unwrap().hosts,
            vec!["www.example"]
        );
        // This computer: exactly the port in the address.
        let c = plan("http://localhost:5173/cart", id.clone()).unwrap();
        assert_eq!(c.hosts, vec!["localhost"]);
        assert_eq!(
            c.private,
            vec![("localhost".to_string(), "127.0.0.1:5173".parse().unwrap())]
        );
        assert!(c.allow_http);
        // An address without a site name is refused.
        assert!(plan("http://192.168.0.1/", id).is_err());
        // SECURITY: the window cannot change what the agent asked for (CWE-345).
        for extra in [
            json!({"requestId": ID, "task": "other words"}),
            json!({"requestId": ID, "hosts": ["evil.example"]}),
            json!({"requestId": ID, "startUrl": "https://evil.example/"}),
            json!({"requestId": ID, "private": [{"host": "shop.example", "address": "127.0.0.1:22"}]}),
            json!({"requestId": ID, "allowHttp": true}),
        ] {
            assert!(plan("https://shop.example/", extra.clone()).is_err(), "{extra}");
        }
    }

    #[test]
    fn only_the_answer_and_counts_go_back_to_the_agent() {
        let run = json!({
            "id": "r1", "task": "secret task", "hosts": ["shop.example"], "approvalsAsked": 2, "approvalsAllowed": 1,
            "report": {
                "answer": "9 to 5", "stop": "done",
                "steps": [{"n": 1, "action": "navigate https://shop.example/private"}, {"n": 2}],
                "writes_passed": ["POST https://shop.example/contact"], "scouted": ["/a"]
            }
        });
        let v = outcome(&run);
        assert_eq!(
            v,
            json!({"answer": "9 to 5", "stop": "done", "steps": 2, "approvals_asked": 2, "approvals_allowed": 1})
        );
        // A run without a report gives an empty outcome, not an error.
        assert_eq!(outcome(&json!({"report": null}))["answer"], Value::Null);
    }
}
