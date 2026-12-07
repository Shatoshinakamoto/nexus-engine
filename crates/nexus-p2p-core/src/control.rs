//! control -- admin actions ported from the website's admin pages into the desktop app (redesign R2b, step 1;
//! docs/restructure/desktop-visibility-and-redesign.md section 5.5).
//!
//! Purpose: an operator can act on the gateway from the app, not only look at it. Step 1 has two actions that the
//! gateway already offers:
//!
//! | Call | Route | What it does |
//! |---|---|---|
//! | [`rebalance`] | `POST /v1/admin/rebalance` | re-evaluates which cluster each node belongs to (by its VRAM) and prunes nodes with no heartbeat for ten timeouts; answers the nodes that moved |
//! | [`set_node_state`] | `POST /v1/admin/nodes/state` | drain (no new work), quarantine (no work at all) or ready (both cleared) for one node |
//! | [`pull_model`] | `POST /api/pull` | step 2: asks chosen attached nodes (and optionally the gateway's own Ollama) to download and load one model; each node checks the signed digest and its own operator's allow-list (ADR-005) |
//!
//! Inputs and trust boundaries: the node name and state come from the webview (untrusted) and are checked here with
//! the gateway's own allow-lists before anything is sent (CWE-20); the gateway checks them again. The answers hold
//! node names chosen by node operators: cut, stripped of control characters and capped before the webview sees them
//! (CWE-117, CWE-400).
//! Security: every call goes through [`Admin`], so the admin key stays in Rust and the TLS rules of `admin.rs` apply
//! (CWE-522, NIST SC-8). The view asks before each action (NIST AC-3); the gateway writes an audit line for both
//! (NIST AU-2). Failures return one plain message (CWE-209).
//! A pull can take many minutes, so [`pull_model`] uses [`Admin::post_long`] with [`PULL_TIMEOUT`] instead of the
//! usual 10 s; the gateway allows one pull at a time and caps each target at 30 minutes (CWE-770).
//! Dependencies: serde and serde_json only (already in the crate); helpers from [`crate::observe`].

use crate::admin::{peer_id_ok, Admin, AdminError};
use crate::observe::{list, s};
use serde::Serialize;
use serde_json::{json, Value};
use std::time::Duration;

/// The node states the gateway accepts (`StateDraining`, `StateQuarantined`, `StateReady` in core.go).
pub const NODE_STATES: [&str; 3] = ["draining", "quarantined", "ready"];

/// Most moved nodes kept from one rebalance answer. SECURITY: bounds the answer (CWE-400).
const MAX_MOVED: usize = 500;

/// True for a node name the gateway accepts: its `nameRe`, `^[\w .@-]{1,64}$`, where Go's `\w` is ASCII letters,
/// digits and `_`. SECURITY: checked before sending (CWE-20).
pub fn node_name_ok(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b' ' | b'.' | b'@' | b'-'))
}

/// The request body of [`set_node_state`]. Errors name the rule, never the value (CWE-209).
pub fn node_state_body(node: &str, state: &str) -> Result<String, AdminError> {
    if !node_name_ok(node) {
        return Err(AdminError::Invalid(
            "that is not a node name the gateway knows",
        ));
    }
    if !NODE_STATES.contains(&state) {
        return Err(AdminError::Invalid(
            "the state must be draining, quarantined or ready",
        ));
    }
    Ok(json!({ "node": node, "state": state }).to_string())
}

/// One node that a rebalance moved to another cluster.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Moved {
    pub node: String,
    pub from: String,
    pub to: String,
}

/// Parses the rebalance answer `{"moved": [{"node", "from", "to"}]}`. Fails closed on anything else.
pub fn parse_rebalance(body: &str) -> Result<Vec<Moved>, AdminError> {
    let v: Value = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    if !v.get("moved").is_some_and(Value::is_array) {
        return Err(AdminError::Answer);
    }
    Ok(list(&v, "moved")
        .take(MAX_MOVED)
        .map(|m| Moved {
            node: s(m, "node", 64),
            from: s(m, "from", 64),
            to: s(m, "to", 64),
        })
        .collect())
}

/// Runs a rebalance and returns the nodes that moved (often none).
pub fn rebalance(a: &Admin) -> Result<Vec<Moved>, AdminError> {
    parse_rebalance(&a.send("POST", "/v1/admin/rebalance", Some("{}".into()))?)
}

/// Sets one node's state. The node must be known to the gateway (404 otherwise, shown as the gateway's message).
pub fn set_node_state(a: &Admin, node: &str, state: &str) -> Result<(), AdminError> {
    let body = node_state_body(node, state)?;
    a.send("POST", "/v1/admin/nodes/state", Some(body))
        .map(|_| ())
}

/// Most targets in one pull, the gateway's `maxPullTargets`. SECURITY: bounds the request (CWE-770).
pub const MAX_PULL_TARGETS: usize = 64;

/// How long the app waits for a pull: the gateway's 30 minutes for the nodes (in parallel), then up to 30 more for
/// its own Ollama when `local` is chosen, plus a margin. SECURITY: still bounded, so a stuck gateway cannot hold the
/// call forever (CWE-400).
pub const PULL_TIMEOUT: Duration = Duration::from_secs(62 * 60);

/// True for a model name the gateway accepts: its `modelNameRe`, `^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`.
/// SECURITY: checked before sending (CWE-20).
pub fn model_name_ok(m: &str) -> bool {
    let b = m.as_bytes();
    (1..=200).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-')
        })
}

/// True for an empty digest (the gateway then uses its catalog pin or what a node reports) or a sha256 digest, with
/// or without the `sha256:` prefix: the gateway's `digestRe`. SECURITY: checked before sending (CWE-20).
pub fn digest_ok(d: &str) -> bool {
    let hex = d.strip_prefix("sha256:").unwrap_or(d);
    d.is_empty()
        || (hex.len() == 64
            && hex
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

/// The request body of [`pull_model`]: the model, an optional digest, the attached nodes' peer ids and whether the
/// gateway's own Ollama loads it too. Errors name the rule, never the value (CWE-209).
pub fn pull_body(
    model: &str,
    digest: &str,
    peer_ids: &[String],
    local: bool,
) -> Result<String, AdminError> {
    if !model_name_ok(model) {
        return Err(AdminError::Invalid(
            "the model name must be like llama3.2:1b (letters, digits and . _ : / @ + -, at most 200)",
        ));
    }
    if !digest_ok(digest) {
        return Err(AdminError::Invalid(
            "the digest must be empty or sha256 followed by 64 lowercase hex digits",
        ));
    }
    if peer_ids.is_empty() && !local {
        return Err(AdminError::Invalid(
            "choose at least one node, or the gateway's own Ollama",
        ));
    }
    if peer_ids.len() > MAX_PULL_TARGETS {
        return Err(AdminError::Invalid("one pull can address at most 64 nodes"));
    }
    if !peer_ids.iter().all(|p| peer_id_ok(p)) {
        return Err(AdminError::Invalid("that is not a node's peer id"));
    }
    let mut body = json!({ "model": model, "peer_ids": peer_ids, "local": local });
    if !digest.is_empty() {
        body["digest"] = json!(digest);
    }
    Ok(body.to_string())
}

/// One target's outcome: `peer:<id>` or `local`, and the gateway's or node's short error code when it failed.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PullTarget {
    pub target: String,
    pub ok: bool,
    pub error: String,
}

/// The pull answer: `success`, `partial` or `failed`, the model, the digest used (empty when none) and each target.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Pulled {
    pub status: String,
    pub model: String,
    pub digest: String,
    pub results: Vec<PullTarget>,
}

/// Parses the pull answer (both 200 and 502 carry it). Fails closed on anything else.
/// SECURITY: node error codes are untrusted; every string is cut and cleaned (CWE-117, CWE-400).
pub fn parse_pull(body: &str) -> Result<Pulled, AdminError> {
    let v: Value = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    let status = s(&v, "status", 16);
    if !matches!(status.as_str(), "success" | "partial" | "failed")
        || !v.get("results").is_some_and(Value::is_array)
    {
        return Err(AdminError::Answer);
    }
    Ok(Pulled {
        status,
        model: s(&v, "model", 200),
        digest: s(&v, "digest", 71),
        results: list(&v, "results")
            .take(MAX_PULL_TARGETS + 1)
            .map(|r| PullTarget {
                target: s(r, "target", 45),
                ok: r.get("ok").and_then(Value::as_bool).unwrap_or(false),
                error: s(r, "error", 64),
            })
            .collect(),
    })
}

/// Asks the chosen nodes (and the gateway's Ollama when `local`) to download and load `model`; waits until every
/// target answered or [`PULL_TIMEOUT`] passed.
///
/// The gateway's 400, 404 and 409 answers are turned into plain messages for this call (the shared ones in
/// [`AdminError`] speak of node approval).
pub fn pull_model(
    a: &Admin,
    model: &str,
    digest: &str,
    peer_ids: &[String],
    local: bool,
) -> Result<Pulled, AdminError> {
    let body = pull_body(model, digest, peer_ids, local)?;
    match a.post_long("/api/pull", body, PULL_TIMEOUT, &[502]) {
        Ok((_, text)) => parse_pull(&text),
        Err(AdminError::Status(400)) => Err(AdminError::Invalid(
            "the gateway refused the request; when no node reports this model yet, give its sha256 digest",
        )),
        Err(AdminError::Status(404)) => Err(AdminError::Invalid(
            "the gateway's model catalog does not list that model, or node attachment is off",
        )),
        Err(AdminError::Status(409)) => Err(AdminError::Invalid(
            "another pull is still running on this gateway; try again when it ends",
        )),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_names_follow_the_gateway() {
        for ok in ["gpu-box-1", "lab node.2", "a@b", "x_y"] {
            assert!(node_name_ok(ok), "{ok}");
        }
        // SECURITY: hostile names are refused before sending (CWE-20).
        for bad in ["", &"a".repeat(65), "a/b", "a\nb", "ü", "a\"b", "<i>"] {
            assert!(!node_name_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn node_state_body_allows_three_states_only() {
        assert_eq!(
            node_state_body("n1", "draining").unwrap(),
            r#"{"node":"n1","state":"draining"}"#
        );
        assert!(node_state_body("n1", "ready").is_ok());
        assert!(node_state_body("n1", "quarantined").is_ok());
        assert!(node_state_body("n1", "deleted").is_err());
        assert!(node_state_body("n1", "").is_err());
        assert!(node_state_body("bad/name", "ready").is_err());
    }

    #[test]
    fn rebalance_answer_is_bounded_and_cleaned() {
        let m =
            parse_rebalance(r#"{"moved":[{"node":"n\u001b[31m1","from":"small","to":"large"}]}"#)
                .unwrap();
        assert_eq!(m.len(), 1);
        assert!(!m[0].node.contains('\u{1b}'));
        assert_eq!(m[0].to, "large");
        assert!(parse_rebalance(r#"{"moved":[]}"#).unwrap().is_empty());
        // SECURITY: fail closed on an unexpected answer.
        assert!(parse_rebalance("{}").is_err());
        assert!(parse_rebalance("not json").is_err());
        let many = format!(
            r#"{{"moved":[{}]}}"#,
            vec![r#"{"node":"n","from":"a","to":"b"}"#; 600].join(",")
        );
        assert_eq!(parse_rebalance(&many).unwrap().len(), MAX_MOVED);
    }

    #[test]
    fn pull_inputs_follow_the_gateway() {
        for ok in ["llama3.2:1b", "hf.co/org/m@x+y", "Qwen3_8B-q4"] {
            assert!(model_name_ok(ok), "{ok}");
        }
        // SECURITY: refused before sending (CWE-20).
        for bad in ["", ":x", "a b", "a\nb", "m;rm", &"a".repeat(201), "ü"] {
            assert!(!model_name_ok(bad), "{bad:?}");
        }
        let hex = "a".repeat(64);
        assert!(digest_ok(""));
        assert!(digest_ok(&hex));
        assert!(digest_ok(&format!("sha256:{hex}")));
        assert!(!digest_ok(&"A".repeat(64)));
        assert!(!digest_ok(&"a".repeat(63)));
        assert!(!digest_ok("sha256:"));
        assert!(!digest_ok(&format!("md5:{hex}")));
    }

    #[test]
    fn pull_body_needs_a_target_and_valid_ids() {
        let id = "0123456789abcdef0123456789abcdef01234567".to_string();
        let b: Value =
            serde_json::from_str(&pull_body("m:1b", "", std::slice::from_ref(&id), false).unwrap())
                .unwrap();
        assert_eq!(b["model"], "m:1b");
        assert_eq!(b["peer_ids"][0], id.as_str());
        assert!(b.get("digest").is_none());
        let d = format!("sha256:{}", "b".repeat(64));
        let b: Value = serde_json::from_str(&pull_body("m", &d, &[], true).unwrap()).unwrap();
        assert_eq!(b["digest"], d.as_str());
        assert_eq!(b["local"], true);
        assert!(pull_body("m", "", &[], false).is_err());
        assert!(pull_body("m", "", &["not-a-peer".into()], false).is_err());
        assert!(pull_body("m", "", &vec![id; MAX_PULL_TARGETS + 1], false).is_err());
        assert!(pull_body("bad name", "", &[], true).is_err());
    }

    #[test]
    fn pull_answer_is_bounded_and_cleaned() {
        let p = parse_pull(
            r#"{"status":"partial","model":"m","digest":null,"results":[{"target":"peer:ab","ok":true},{"target":"local","ok":false,"error":"pull\u001b[2Jfailed"}]}"#,
        )
        .unwrap();
        assert_eq!(p.status, "partial");
        assert_eq!(p.digest, "");
        assert_eq!(p.results.len(), 2);
        assert!(p.results[0].ok && p.results[0].error.is_empty());
        assert!(!p.results[1].ok && !p.results[1].error.contains('\u{1b}'));
        // SECURITY: fail closed on an unexpected answer.
        assert!(parse_pull(r#"{"status":"done","results":[]}"#).is_err());
        assert!(parse_pull(r#"{"status":"success"}"#).is_err());
        assert!(parse_pull("<html>").is_err());
        let long = format!(
            r#"{{"status":"failed","results":[{{"target":"{}","ok":false,"error":"{}"}}]}}"#,
            "t".repeat(500),
            "e".repeat(500)
        );
        let p = parse_pull(&long).unwrap();
        assert!(
            p.results[0].target.chars().count() <= 45 && p.results[0].error.chars().count() <= 64
        );
    }
}
