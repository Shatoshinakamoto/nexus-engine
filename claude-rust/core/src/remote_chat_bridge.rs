//! File: claude-rust/core/src/remote_chat_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: chat with a model on a saved Connection (an OpenAI-compatible provider or a P2P-AI gateway) from the
//! Develop tab (owner request 2026-12-06, plan DEV-27): `connections.complete {id, model, messages, options}`
//! sends one non-streaming `POST <base>/v1/chat/completions` and returns the answer and token counts.
//! Inputs: window payloads (untrusted); the provider's JSON answer (untrusted).
//! Outputs: `{ok, content, usage: {promptTokens, completionTokens}}`.
//!
//! Security controls:
//! - Refused while Connections are off; only a saved chat connection (not a search one), only its confirmed https
//!   address; the key from the OS key store goes only there and never back to the window (CWE-522, CWE-918).
//! - Data leaves the computer: the first chat sent to a connection in each app run asks in a native dialog that
//!   names the host (NIST AC-4 information flow, privacy by default); declining sends nothing.
//! - The request is validated by the same rules as local chat (crate::chat::validate_chat_request: roles, sizes,
//!   model pattern, option ranges); pictures are not sent to other services (CWE-20, CWE-400, CWE-200).
//! - The answer is capped at 4 MiB and 180 s; the content is returned as text, never interpreted (CWE-400,
//!   CWE-94); the activity log names the host and model, never the messages (CWE-532, NIST AU-2).
//!
//! Dependencies: crate::connections, crate::chat (validation), crate::catalog_search (POST), crate::secrets.

use super::*;
use std::collections::HashSet;
use std::sync::LazyLock;

/// Connections the person allowed to receive chats in this run of the app.
static CHAT_ALLOWED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

const REMOTE_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_REMOTE_REPLY: usize = 4 * 1024 * 1024;

fn rc_bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

/// Builds the OpenAI-style body from a validated local chat body (pictures refused, options lifted).
pub(crate) fn openai_body(validated: &Value, model: &str) -> Result<Value, &'static str> {
    let msgs = validated["messages"].as_array().cloned().unwrap_or_default();
    if msgs.iter().any(|m| m.get("images").is_some()) {
        return Err("Pictures are not sent to other services. Remove them or pick a local model.");
    }
    let mut body = json!({ "model": model, "messages": msgs, "stream": false });
    if let Some(o) = validated.get("options").and_then(Value::as_object) {
        for k in ["temperature", "top_p"] {
            if let Some(v) = o.get(k) {
                body[k] = v.clone();
            }
        }
        if let Some(v) = o.get("num_predict") {
            body["max_tokens"] = v.clone();
        }
    }
    Ok(body)
}

/// Reads `choices[0].message.content` and `usage` from an OpenAI-style answer.
pub(crate) fn parse_completion(text: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(text).ok()?;
    let content = v.get("choices")?.get(0)?.get("message")?.get("content")?.as_str()?;
    let u = v.get("usage");
    Some(json!({
        "content": content,
        "usage": {
            "promptTokens": u.and_then(|u| u.get("prompt_tokens")).and_then(Value::as_u64),
            "completionTokens": u.and_then(|u| u.get("completion_tokens")).and_then(Value::as_u64),
        }
    }))
}

/// SHP-15: the typed answer for a used-up plan or credit, so the chat can offer "switch and share the context" or
/// "stay". Nothing else changes: no other connection is tried (NIST AC-4).
fn refused_by_limit(status: u16, text: &str) -> Option<Value> {
    let l = crate::usage_limit::from_reply(status, None, text.as_bytes())?;
    let mut v = rc_bad(l.message());
    v["limit"] = json!({ "code": l.code, "retryAfter": l.retry_after });
    Some(v)
}

impl Bridge {
    /// `connections.complete {id, model, messages, options?}`.
    pub(super) async fn connections_complete(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(id) = field(p, "id")
            .and_then(Value::as_str)
            .filter(|i| crate::connections::is_connection_id(i))
            .map(str::to_string)
        else {
            return Ok(rc_bad("Unknown connection."));
        };
        // Same validation as local chat; the model name pattern applies too.
        let validated = match crate::chat::validate_chat_request(p) {
            Ok(v) => v,
            Err(e) => return Ok(failure(&e)),
        };
        let model = validated["model"].as_str().unwrap_or("").to_string();
        let body = match openai_body(&validated, &model) {
            Ok(b) => b,
            Err(e) => return Ok(rc_bad(e)),
        };
        let st = self.connections_state().await?;
        if !st.enabled {
            return Ok(
                json!({ "ok": false, "error": "Connections are off. Switch them on in Connections first.", "code": "E_PRIVACY_LOCK" }),
            );
        }
        let Some(c) = st.items.into_iter().find(|c| c.id == id && c.kind.is_chat()) else {
            return Ok(rc_bad("Unknown chat connection."));
        };
        let host = c.host();
        let allowed = CHAT_ALLOWED.lock().unwrap_or_else(|e| e.into_inner()).contains(&id);
        if !allowed {
            // SECURITY: chats leave this computer only after the person agreed for this host (NIST AC-4).
            let req = ApprovalRequest {
                action: "connections.complete".into(),
                target: utf16_prefix(&host, 200),
                title: format!("Send Develop chats to {}?", crate::describe::quote(&host, 80)),
                detail: vec![
                    format!("Connection: {}", crate::describe::quote(&c.name, 80)),
                    format!("Model: {}", crate::describe::quote(&model, 120)),
                    "The chat's messages, the project's board summary and instructions go to this service.".into(),
                    "The app asks once per connection each time it starts.".into(),
                ],
                body: json!({ "id": id, "host": host }),
                allow_label: Some("Send".into()),
            };
            let answer = self.deps.approvals.request(&req).await?;
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "Nothing was sent."));
            }
            CHAT_ALLOWED.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone());
        }
        let key = match &c.secret {
            Some(name) => {
                let secrets = Arc::clone(&self.deps.secrets);
                let n = name.clone();
                match blocking(move || secrets.get(&n)).await? {
                    Some(k) => Some(k),
                    None => return Ok(rc_bad("The key this connection uses is not stored. Add it under Settings › Keys.")),
                }
            }
            None => None,
        };
        let url = crate::connections::api_url(&c.base_url, "chat/completions");
        let reply = self
            .deps
            .catalog
            .post_json(url, body.to_string(), key, REMOTE_TIMEOUT, MAX_REMOTE_REPLY)
            .await;
        let out = match reply {
            Ok(r) if (200..300).contains(&r.status) => match parse_completion(&r.text) {
                Some(mut v) => {
                    v["ok"] = json!(true);
                    v
                }
                None => rc_bad("The service answered, but not with an OpenAI-style chat answer."),
            },
            Ok(r) if refused_by_limit(r.status, &r.text).is_some() => refused_by_limit(r.status, &r.text).unwrap_or_default(),
            Ok(r) if r.status == 401 || r.status == 403 => rc_bad("The service refused the key."),
            Ok(r) if r.status == 429 => rc_bad("The service is rate-limiting; try again shortly."),
            Ok(r) => rc_bad(format!("The service answered with HTTP {}.", r.status)),
            Err(crate::catalog_search::FetchError::Timeout) => {
                json!({ "ok": false, "error": "No answer within 180 seconds.", "code": "E_TIMEOUT" })
            }
            Err(crate::catalog_search::FetchError::TooLarge) => {
                json!({ "ok": false, "error": "The answer was larger than 4 MiB.", "code": "E_TOO_LARGE" })
            }
            Err(crate::catalog_search::FetchError::Unreachable) => {
                json!({ "ok": false, "error": "The service could not be reached over https.", "code": "E_UNAVAILABLE" })
            }
        };
        self.audit(NewAuditEntry {
            action: "connections.complete".into(),
            target: utf16_prefix(&format!("{host} {model}"), 200),
            decision: "allowed".into(),
            detail: if out["ok"] == true { "Answered".into() } else { "Failed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_and_answers() {
        let v = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "options": {"temperature": 0.2, "num_predict": 64}});
        let b = openai_body(&v, "m").unwrap();
        assert_eq!(b["temperature"], 0.2);
        assert_eq!(b["max_tokens"], 64);
        assert_eq!(b["stream"], false);
        let img = json!({"messages": [{"role": "user", "content": "x", "images": ["AAAA"]}]});
        assert!(openai_body(&img, "m").is_err());
        let a = parse_completion(r#"{"choices":[{"message":{"content":"Hello"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}"#).unwrap();
        assert_eq!(a["content"], "Hello");
        assert_eq!(a["usage"]["promptTokens"], 3);
        assert!(parse_completion("{}").is_none());
    }

    /// SHP-15: a used-up plan is typed; a plain rate limit and a refused key keep their own sentences.
    #[test]
    fn only_a_usage_limit_is_typed() {
        let v = refused_by_limit(429, r#"{"error":{"code":"insufficient_quota","message":"<b>pay</b>"}}"#).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["limit"]["code"], "insufficient_quota");
        assert!(!v["error"].as_str().unwrap().contains("pay"), "the provider's text is not shown");
        assert!(refused_by_limit(429, r#"{"error":{"code":"rate_limit_exceeded"}}"#).is_none());
        assert!(refused_by_limit(403, "{}").is_none());
    }
}
