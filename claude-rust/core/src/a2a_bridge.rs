//! File: claude-rust/core/src/a2a_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the desktop's "Outside agents (A2A)" section in Develop › Agents & swarm (plan A2A-2, desktop entries;
//! owner decision "Full core opt in", 2026-12-21). It gives the window the same allow-list and task actions as the
//! terminal `nexus a2a` command (crate::a2a_client): review, add and remove agents, adopt members of a NEXUS hub's
//! signed directory (A2A-4a), send a task, refresh or cancel it, and approve or reject the write it asks for.
//! Methods: `a2a.list {}`, `a2a.agent {action: add|remove|adopt, ...}`, `a2a.directory {hub}`,
//! `a2a.task {action: send|get|cancel|approve|reject, agent, ...}`.
//! Inputs: window payloads (untrusted), remote Agent Cards, directories and task answers (untrusted; CWE-20, CWE-347,
//! NIST SI-10).
//! Outputs: `{ok, ...}` envelopes; the allow-list file `<data dir>/a2a/agents.json` (shared with `nexus a2a`).
//!
//! OPT-IN: `a2a.list` and `a2a.agent {action: remove}` work with A2A off so the person can review and prune the list;
//! everything else refuses unless the switch in Settings (UIX-11) or `NEXUS_A2A_CLIENT=1` is on and the local NEXUS runtime answers that Offline Mode
//! is off (an unreachable runtime counts as on). Remove this file, its `mod` line and the four match arms in
//! bridge.rs (plus the four method names in methods.rs / methods.ts) to remove the feature.
//!
//! Security controls (CWE / NIST / OWASP):
//! - Off by default and in Offline Mode (CISA Secure by Design, NIST CM-7, SC-7, CWE-1188); the runtime address is
//!   loopback only (crate::a2a_client::Net::require_online).
//! - The window acts as the person (like coord.act): every add/adopt/approve is a person click. Adding checks the
//!   card's JWS EdDSA signature with the typed key before saving; adopting re-reads the hub's signed directory here,
//!   so the window never supplies a card address or key (CWE-345, CWE-347).
//! - Names, ids, actions and digests are allow-listed before any work (CWE-20); text is size-capped (CWE-400).
//! - Tokens only from `NEXUS_A2A_TOKEN_*` variables in crate::a2a_client; this file never reads, stores or returns
//!   them (CWE-522, CWE-532).
//! - Remote text is cleaned and labelled `untrusted` (crate::a2a_client::task_view); the view renders it as text
//!   only (CWE-74, CWE-79, CWE-150, OWASP LLM01).
//! - Error texts are the client's fixed messages; no file paths (CWE-209).
//! - Network work runs on its own thread with the client's timeouts and 4 MiB cap, off the async threads (CWE-400).
//!
//! Dependencies: crate::a2a_client (reqwest/rustls client, signature checks, allow-list IO).

use super::*;
use crate::a2a_client as a2a;

/// Longest task text the window may send (same as the terminal cap).
const MAX_TEXT: usize = a2a::MAX_TASK_BYTES;

fn bad(msg: &str) -> Value {
    json!({ "ok": false, "error": msg, "code": "E_BAD_REQUEST" })
}

fn fail(code: &str, msg: String) -> Value {
    json!({ "ok": false, "error": msg, "code": code })
}

/// A string field, trimmed, at most `max` bytes; None when missing or the wrong type.
fn text(p: &Value, key: &str, max: usize) -> Option<String> {
    match field(p, key) {
        Some(Value::String(s)) if s.len() <= max => Some(s.trim().to_string()),
        _ => None,
    }
}

/// An optional token variable name: empty or missing is None; anything else must be `NEXUS_A2A_TOKEN_*`.
fn token_env(p: &Value) -> Result<Option<String>, Value> {
    match text(p, "tokenEnv", 64) {
        None => match field(p, "tokenEnv") {
            None | Some(Value::Null) => Ok(None),
            _ => Err(bad("The token variable must be NEXUS_A2A_TOKEN_ then A-Z, 0-9 or _.")),
        },
        Some(t) if t.is_empty() => Ok(None),
        Some(t) if a2a::valid_token_env(&t) => Ok(Some(t)),
        Some(_) => Err(bad("The token variable must be NEXUS_A2A_TOKEN_ then A-Z, 0-9 or _.")),
    }
}

/// The allow-list as the window sees it: names, card addresses, the first 16 hex digits of each key, token variable
/// names (never values).
fn agents_view(list: &[a2a::Agent]) -> Value {
    Value::Array(
        list.iter()
            .map(|a| json!({ "name": a.name, "cardUrl": a.card_url, "keyStart": a2a::key_hex(&a.key)[..16].to_string(), "tokenEnv": a.token_env }))
            .collect(),
    )
}

/// The local runtime asked about Offline Mode: `NEXUS_A2A_RUNTIME` if set (loopback only, checked by the client),
/// else the default NEXUS runtime address.
fn runtime_url() -> String {
    std::env::var("NEXUS_A2A_RUNTIME").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| a2a::DEFAULT_RUNTIME.to_string())
}

/// Runs `work` with a ready network client after the gates, on a thread of its own (the client drives its own small
/// runtime, which must not start inside the bridge's async runtime).
/// Security: fail closed: switch off, Offline Mode on or an unreachable runtime all refuse (NIST SC-7, CWE-1188).
async fn online<T: Send + 'static>(on: bool, work: impl FnOnce(&a2a::Net) -> Result<T, String> + Send + 'static) -> Result<Result<T, Value>, BridgeError> {
    if !on {
        return Ok(Err(fail("E_NOT_ALLOWED", "Outside agents are off. Turn them on in Settings › Extra features.".into())));
    }
    blocking(move || {
        let r = std::thread::spawn(move || -> Result<T, Value> {
            let net = a2a::Net::new().map_err(|e| fail("E_UNAVAILABLE", e))?;
            net.require_online(&runtime_url()).map_err(|e| fail("E_NOT_ALLOWED", e))?;
            work(&net).map_err(|e| fail("E_UPSTREAM", e))
        })
        .join()
        .map_err(|_| BridgeError::internal())?;
        Ok(r)
    })
    .await
}

impl Bridge {
    /// `<data dir>` (the develop folder's parent), where `nexus a2a` keeps `a2a/agents.json` too.
    fn a2a_data(&self) -> std::path::PathBuf {
        self.deps.develop_dir.parent().map(std::path::Path::to_path_buf).unwrap_or_default()
    }

    /// Whether outside agents are on: the switch in Settings (UIX-11), or the variable `nexus a2a` uses as well.
    fn a2a_on(&self) -> bool {
        crate::extras::is_on(&self.deps.config.get().extras, "a2aClient") || a2a::gate_on()
    }

    /// `a2a.list {}`: whether A2A is on, and the allow-list (works with A2A off).
    pub(super) async fn a2a_list(&self, _p: &Value) -> Result<Value, BridgeError> {
        let data = self.a2a_data();
        let on = self.a2a_on();
        let r = blocking(move || Ok(a2a::load_agents(&data))).await?;
        Ok(match r {
            Ok(list) => json!({ "ok": true, "enabled": on, "switch": a2a::ENV_GATE, "agents": agents_view(&list), "max": a2a::MAX_AGENTS }),
            Err(e) => fail("E_IO", e),
        })
    }

    /// `a2a.agent {action: "add", name, cardUrl, key, tokenEnv?}` | `{action: "remove", name}` |
    /// `{action: "adopt", hub, memberId, name, tokenEnv?}`. The window acts as the person.
    pub(super) async fn a2a_agent(&self, p: &Value) -> Result<Value, BridgeError> {
        let data = self.a2a_data();
        let action = text(p, "action", 16).unwrap_or_default();
        let Some(name) = text(p, "name", 32).filter(|n| a2a::valid_name(n)) else {
            return Ok(bad("The name must be 1-32 of a-z, 0-9 and -."));
        };
        match action.as_str() {
            "remove" => {
                let r = blocking(move || {
                    Ok((|| -> Result<Value, String> {
                        let mut list = a2a::load_agents(&data)?;
                        let before = list.len();
                        list.retain(|a| a.name != name);
                        if list.len() == before {
                            return Err("That agent is not on the A2A allow-list.".into());
                        }
                        a2a::save_agents(&data, &list)?;
                        Ok(agents_view(&list))
                    })())
                })
                .await?;
                Ok(match r {
                    Ok(agents) => json!({ "ok": true, "agents": agents }),
                    Err(e) => bad(&e),
                })
            }
            "add" | "adopt" => {
                let tok = match token_env(p) {
                    Ok(t) => t,
                    Err(v) => return Ok(v),
                };
                // What to fetch: a typed card address and key (add), or a hub member to look up here (adopt).
                let source = if action == "add" {
                    let Some(card) = text(p, "cardUrl", 2048).filter(|c| a2a::check_url(c).is_ok()) else {
                        return Ok(bad("The card address must be https (or http on this computer), with no user name or fragment."));
                    };
                    let Ok(key) = a2a::parse_key(&text(p, "key", 64).unwrap_or_default()) else {
                        return Ok(bad("The card key must be 64 hex digits (an Ed25519 public key)."));
                    };
                    Err((card, key))
                } else {
                    let Some(hub) = text(p, "hub", 32).filter(|n| a2a::valid_name(n)) else {
                        return Ok(bad("Pick a hub from the list."));
                    };
                    let Some(member) = text(p, "memberId", 128).filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))) else {
                        return Ok(bad("Pick a member from the hub's directory."));
                    };
                    Ok((hub, member))
                };
                let r = online(self.a2a_on(), move |net| {
                    let mut list = a2a::load_agents(&data)?;
                    if list.iter().any(|a| a.name == name) {
                        return Err(format!("{name} is already on the allow-list (remove it first)."));
                    }
                    if list.len() >= a2a::MAX_AGENTS {
                        return Err("The A2A allow-list is full.".into());
                    }
                    let agent = match source {
                        Err((card_url, key)) => a2a::Agent { name: name.clone(), card_url, key, token_env: tok },
                        Ok((hub, member)) => {
                            let hub = list.iter().find(|a| a.name == hub).cloned().ok_or("That hub is not on the A2A allow-list.")?;
                            // SECURITY: the member's address and key come from the hub's signed, current list read
                            // here, never from the window (CWE-345).
                            let e = net.directory(&hub)?.into_iter().find(|e| e.id == member).ok_or("That member is not in the hub's directory (show it again).")?;
                            a2a::Agent { name: name.clone(), card_url: e.card_url, key: e.key, token_env: tok }
                        }
                    };
                    // SECURITY: the card must verify with the pinned key before the agent is saved (CWE-347).
                    let (card, cu) = net.card(&agent)?;
                    a2a::jsonrpc_url(&card, &cu)?;
                    let card_name = a2a::clean_remote(card.get("name").and_then(Value::as_str).unwrap_or(""), 120);
                    list.push(agent);
                    a2a::save_agents(&data, &list)?;
                    Ok(json!({ "ok": true, "agents": agents_view(&list), "cardName": card_name, "untrusted": ["cardName"] }))
                })
                .await?;
                Ok(r.unwrap_or_else(|e| e))
            }
            _ => Ok(bad("Unknown action.")),
        }
    }

    /// `a2a.directory {hub}`: the members of an allow-listed NEXUS hub's signed directory (A2A-4a).
    pub(super) async fn a2a_directory(&self, p: &Value) -> Result<Value, BridgeError> {
        let data = self.a2a_data();
        let Some(hub) = text(p, "hub", 32).filter(|n| a2a::valid_name(n)) else {
            return Ok(bad("Pick a hub from the list."));
        };
        let r = online(self.a2a_on(), move |net| {
            let list = a2a::load_agents(&data)?;
            let hub = list.into_iter().find(|a| a.name == hub).ok_or("That hub is not on the A2A allow-list.")?;
            let members: Vec<Value> = net
                .directory(&hub)?
                .into_iter()
                .map(|e| json!({ "id": e.id, "name": e.name, "cardUrl": a2a::clean_remote(&e.card_url, 300), "key": a2a::key_hex(&e.key) }))
                .collect();
            Ok(json!({ "ok": true, "hub": hub.name, "members": members, "untrusted": ["name", "cardUrl"] }))
        })
        .await?;
        Ok(r.unwrap_or_else(|e| e))
    }

    /// `a2a.task {action: "send", agent, text}` | `{action: "get" | "cancel", agent, taskId}` |
    /// `{action: "approve" | "reject", agent, taskId, approvalId, argumentsSha256}`.
    pub(super) async fn a2a_task(&self, p: &Value) -> Result<Value, BridgeError> {
        let data = self.a2a_data();
        let action = text(p, "action", 16).unwrap_or_default();
        let Some(agent) = text(p, "agent", 32).filter(|n| a2a::valid_name(n)) else {
            return Ok(bad("Pick an agent from the list."));
        };
        let id_ok = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:".contains(&b));
        let task_id = text(p, "taskId", 128).filter(|t| id_ok(t, 128));
        // Build the JSON-RPC method and params before any network work, so bad input never leaves the machine.
        let (method, params) = match action.as_str() {
            "send" => {
                let Some(t) = text(p, "text", MAX_TEXT).filter(|t| !t.is_empty()) else {
                    return Ok(bad("Type the task (at most 64 KiB)."));
                };
                let mid = a2a::new_message_id();
                if mid.is_empty() {
                    return Ok(fail("E_UNAVAILABLE", "No random message id could be made.".into()));
                }
                // SECURITY: no project, model or tool hints from the window: the remote side's own defaults apply,
                // and its writes still come back as questions for the person (D7, OWASP LLM06).
                match a2a::send_params(&t, None, None, &[], false, &mid) {
                    Ok(p) => ("SendMessage", p),
                    Err(e) => return Ok(bad(&e)),
                }
            }
            "get" | "cancel" => {
                let Some(id) = task_id else { return Ok(bad("Unknown task.")) };
                (if action == "get" { "GetTask" } else { "CancelTask" }, json!({ "id": id }))
            }
            "approve" | "reject" => {
                let Some(id) = task_id else { return Ok(bad("Unknown task.")) };
                let Some(ap) = text(p, "approvalId", 128).filter(|a| id_ok(a, 128)) else { return Ok(bad("Unknown approval.")) };
                let Some(sha) = text(p, "argumentsSha256", 64).filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())) else {
                    return Ok(bad("The arguments digest must be 64 hex digits."));
                };
                let mid = a2a::new_message_id();
                if mid.is_empty() {
                    return Ok(fail("E_UNAVAILABLE", "No random message id could be made.".into()));
                }
                // SECURITY: the answer quotes the approval id and arguments digest the person saw, so the remote side
                // refuses it if the write changed after the click (CWE-345).
                match a2a::decision_params(&id, &ap, &sha, action == "approve", &mid) {
                    Ok(p) => ("SendMessage", p),
                    Err(e) => return Ok(bad(&e)),
                }
            }
            _ => return Ok(bad("Unknown action.")),
        };
        let r = online(self.a2a_on(), move |net| {
            let a = a2a::load_agents(&data)?.into_iter().find(|a| a.name == agent).ok_or("That agent is not on the A2A allow-list.")?;
            let t = net.call(&a, method, params)?;
            let mut view = a2a::task_view(&t);
            view["agent"] = json!(a.name);
            Ok(json!({ "ok": true, "task": view }))
        })
        .await?;
        Ok(r.unwrap_or_else(|e| e))
    }
}
