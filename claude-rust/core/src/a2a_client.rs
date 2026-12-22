//! File: claude-rust/core/src/a2a_client.rs
//!
//! Purpose: NEXUS as an Agent2Agent (A2A) 1.0 *client* (plan A2A-2; owner decision "Full core opt in", 2026-12-21).
//! `nexus a2a ...` hands a task to another agent that speaks A2A (for example a NEXUS P2P gateway with
//! `GATEWAY_A2A=true`), follows it, answers its approval questions and prints its answer. NEXUS's own protocols stay
//! the default; this is an opt-in door to agents outside NEXUS.
//! Inputs: the person's command line; the allow-list `<data>/a2a/agents.json`; remote Agent Cards and JSON-RPC
//!         answers (untrusted, from the network); the local runtime's Offline Mode answer.
//! Outputs: text on the terminal; the allow-list file (owner-only).
//! Security (owner decisions D1, D4, D5, D7, D8 in nexus-p2p-network docs/features/a2a-protocol-support.md):
//!  - Off by default: every network command needs `NEXUS_A2A_CLIENT=1` AND the runtime to say Offline Mode is off;
//!    a runtime that cannot be reached counts as Offline Mode on (fail closed; CISA Secure by Design, NIST CM-7,
//!    SC-7, CWE-1188).
//!  - Only agents on the allow-list are contacted. Each entry pins the agent's Ed25519 card key; a card is used only
//!    when one of its JWS signatures verifies over its RFC 8785 canonical form with that key (EdDSA only, no
//!    "alg":"none"), so a spoofed or altered card is refused (CWE-345, CWE-347, NIST SC-8, SC-13).
//!  - https only, or plain http to this computer; certificate checks on; redirects never followed; the JSON-RPC
//!    address must be on the card's own host (CWE-319, CWE-295, CWE-601, CWE-918).
//!  - Bearer tokens are never stored: an entry names an environment variable `NEXUS_A2A_TOKEN_*` that holds it
//!    (CWE-522, CWE-798); tokens are never printed or logged (CWE-532).
//!  - Every remote text is untrusted: control, zero-width and bidi characters are removed, lengths are capped, and
//!    it is printed under an "untrusted" label; nothing remote is run or fed to a model here (CWE-74, CWE-150,
//!    OWASP LLM01). A remote write question is shown to the person, who answers it with its argument digest.
//!  - Answers are capped (4 MiB) and every request has a timeout (CWE-400). Only A2A 1.0 is spoken (A2A-Version
//!    header; D4). No push notifications, no coordinator threads (D7), no payments (D8).
//!
//! Dependencies: reqwest (https client, already pinned), aws-lc-rs (Ed25519 verify; the provider rustls already
//! uses), base64, serde_json, url, crate::fsutil (owner-only atomic writes).

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};

use crate::fsutil;

/// Environment switch for the whole client (off unless "1", "on" or "true").
pub const ENV_GATE: &str = "NEXUS_A2A_CLIENT";
/// The only protocol version spoken (owner decision D4).
pub const A2A_VERSION: &str = "1.0";
/// Default address of the local runtime, asked for Offline Mode.
pub const DEFAULT_RUNTIME: &str = "http://127.0.0.1:11436";
/// Largest answer read from an agent.
pub const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024;
/// Largest allow-list file.
const MAX_REGISTRY_BYTES: usize = 256 * 1024;
/// Most agents on the allow-list.
pub const MAX_AGENTS: usize = 64;
/// Longest task text sent.
pub const MAX_TASK_BYTES: usize = 64 * 1024;
/// Longest remote text printed.
const MAX_PRINT_CHARS: usize = 16_000;
/// Request timeout.
const TIMEOUT: Duration = Duration::from_secs(90);

const USAGE: &str = "\
nexus a2a: hand tasks to other agents over the A2A 1.0 protocol (opt-in)

Usage:
  nexus a2a list
  nexus a2a add NAME --card URL --key HEX64 [--token-env NEXUS_A2A_TOKEN_X]
  nexus a2a remove NAME
  nexus a2a card NAME
  nexus a2a send NAME \"TASK\" [--project ID] [--model M] [--tools a,b] [--no-wait]
  nexus a2a get NAME TASK_ID
  nexus a2a tasks NAME
  nexus a2a cancel NAME TASK_ID
  nexus a2a approve NAME TASK_ID --approval ID --sha256 HEX64
  nexus a2a reject NAME TASK_ID --approval ID --sha256 HEX64
  nexus a2a directory HUB                     agents a NEXUS hub lists (signed with HUB's pinned key)
  nexus a2a adopt HUB MEMBER_ID --as NAME [--token-env NEXUS_A2A_TOKEN_X]
                                              add a listed agent with the key the hub's directory gives

Options for every command:
  --runtime URL            the local runtime asked for Offline Mode (default http://127.0.0.1:11436; this
                           computer only)
  --nexus-data-dir=PATH    the NEXUS data folder (the allow-list is PATH/a2a/agents.json)

Network commands need NEXUS_A2A_CLIENT=1 and Offline Mode off. Only agents on the allow-list are contacted, and
only when their Agent Card is signed with the pinned key (--key: the agent's Ed25519 public key, 64 hex digits).
A bearer token, when the agent needs one, is read from the named NEXUS_A2A_TOKEN_* variable and never saved.
Everything an agent sends back is untrusted text. A hub's directory (A2A-4a) is checked with the hub's pinned key
and must not be expired; adopt still checks the member's own card with the listed key before saving it.
";

// ---------------------------------------------------------------------------------------------------------------
// RFC 8785 canonical JSON and card signatures
// ---------------------------------------------------------------------------------------------------------------

/// Encodes `v` as RFC 8785 (JCS) canonical JSON for the value kinds an Agent Card holds: objects (keys sorted by
/// UTF-16 code units), arrays, strings, booleans, null and integers.
/// @returns the canonical text, or an error for a non-integer number (refused rather than risk a form the signer
/// did not produce) or nesting deeper than 64.
pub fn canonical_json(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    jcs(v, &mut out, 0)?;
    Ok(out)
}

fn jcs(v: &Value, out: &mut String, depth: usize) -> Result<(), String> {
    // SECURITY: bounded recursion on untrusted JSON (CWE-674).
    if depth > 64 {
        return Err("the card is nested too deeply".into());
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err("the card holds a non-integer number".into());
            }
        }
        Value::String(s) => jcs_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(x, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            // RFC 8785 3.2.3: sort by UTF-16 code units, not by UTF-8 bytes.
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_string(k, out);
                out.push(':');
                jcs(&m[*k], out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// JCS string form: escapes only `"`, `\` and control characters (short forms where JSON has them).
fn jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses a pinned key: 64 hex digits (an Ed25519 public key).
pub fn parse_key(hex: &str) -> Result<[u8; 32], String> {
    let h = hex.trim();
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the key must be 64 hex digits (an Ed25519 public key)".into());
    }
    let mut k = [0u8; 32];
    for (i, chunk) in h.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "bad key")?;
        k[i] = u8::from_str_radix(s, 16).map_err(|_| "bad key")?;
    }
    Ok(k)
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Checks an Agent Card against a pinned Ed25519 key.
/// @param raw the card as received. @param key the pinned public key.
/// @returns the card when one of its signatures verifies; an error otherwise.
/// Security: a JWS signature (A2A 1.0 section 8.4) is checked over `protected + "." + b64url(JCS(card without
/// "signatures"))`; only "alg":"EdDSA" is accepted (no "none", no algorithm confusion; CWE-347, CWE-327).
pub fn verify_card(raw: &[u8], key: &[u8; 32]) -> Result<Value, String> {
    let card: Value = serde_json::from_slice(raw).map_err(|_| "the Agent Card is not JSON".to_string())?;
    let obj = card.as_object().ok_or("the Agent Card is not a JSON object")?;
    let sigs = obj.get("signatures").and_then(Value::as_array).filter(|a| !a.is_empty()).ok_or("the Agent Card is not signed")?;
    let mut body: Map<String, Value> = obj.clone();
    body.remove("signatures");
    let payload = URL_SAFE_NO_PAD.encode(canonical_json(&Value::Object(body))?);
    let pk = aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, key);
    for s in sigs.iter().take(8) {
        let (Some(prot), Some(sig)) = (s.get("protected").and_then(Value::as_str), s.get("signature").and_then(Value::as_str)) else {
            continue;
        };
        let Ok(hdr_raw) = URL_SAFE_NO_PAD.decode(prot) else { continue };
        let Ok(sig_raw) = URL_SAFE_NO_PAD.decode(sig) else { continue };
        let Ok(hdr) = serde_json::from_slice::<Value>(&hdr_raw) else { continue };
        if hdr.get("alg").and_then(Value::as_str) != Some("EdDSA") {
            continue;
        }
        let input = format!("{prot}.{payload}");
        if pk.verify(input.as_bytes(), &sig_raw).is_ok() {
            return Ok(card);
        }
    }
    Err("the Agent Card is not signed with the pinned key".into())
}

// ---------------------------------------------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------------------------------------------

fn is_loopback(u: &url::Url) -> bool {
    matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]" | "::1"))
}

/// Checks an agent address: https anywhere, or http to this computer; no user info, no fragment.
/// Security: plain text never leaves the computer (CWE-319); no credentials in URLs (CWE-598).
pub fn check_url(raw: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(raw.trim()).map_err(|_| "not a URL".to_string())?;
    let ok_scheme = u.scheme() == "https" || (u.scheme() == "http" && is_loopback(&u));
    if !ok_scheme || u.host_str().is_none() {
        return Err("the address must be https (or http on this computer)".into());
    }
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err("the address must have no user name, password or fragment".into());
    }
    Ok(u)
}

/// The JSON-RPC address a verified card names, protocol version 1.0, on the card's own host.
/// Security: a card cannot send the person's token to another host (CWE-918, CWE-522).
pub fn jsonrpc_url(card: &Value, card_url: &url::Url) -> Result<url::Url, String> {
    let ifs = card.get("supportedInterfaces").and_then(Value::as_array).ok_or("the card names no interfaces")?;
    for i in ifs {
        if i.get("protocolBinding").and_then(Value::as_str) != Some("JSONRPC") {
            continue;
        }
        let v = i.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
        if v != A2A_VERSION && !v.starts_with("1.0.") {
            continue;
        }
        let Some(raw) = i.get("url").and_then(Value::as_str) else { continue };
        let u = check_url(raw)?;
        if u.scheme() != card_url.scheme() || u.host_str() != card_url.host_str() || u.port_or_known_default() != card_url.port_or_known_default() {
            return Err("the card's JSON-RPC address is not on the card's own host".into());
        }
        return Ok(u);
    }
    Err("the card offers no A2A 1.0 JSON-RPC interface".into())
}

// ---------------------------------------------------------------------------------------------------------------
// Untrusted text
// ---------------------------------------------------------------------------------------------------------------

/// Makes remote text safe to print: drops control characters other than newline and tab, zero-width and bidi
/// marks, and cuts it to `max` characters.
/// Security: a remote agent cannot move the cursor, rewrite earlier lines or hide text (CWE-150, CWE-74).
pub fn clean_remote(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, c) in s.chars().enumerate() {
        if n >= max {
            out.push_str(" [cut]");
            break;
        }
        let u = c as u32;
        let bad = (u < 0x20 && c != '\n' && c != '\t')
            || (0x7f..=0x9f).contains(&u)
            || (0x200b..=0x200f).contains(&u)
            || (0x202a..=0x202e).contains(&u)
            || (0x2066..=0x2069).contains(&u)
            || u == 0xfeff;
        if !bad {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// Allow-list
// ---------------------------------------------------------------------------------------------------------------

/// One allowed agent.
#[derive(Debug, Clone, PartialEq)]
pub struct Agent {
    /// Short name the person types: 1-32 of a-z, 0-9 and "-".
    pub name: String,
    /// The Agent Card address (https, or http on this computer).
    pub card_url: String,
    /// The pinned Ed25519 card key.
    pub key: [u8; 32],
    /// Name of the environment variable holding the bearer token, if the agent needs one.
    pub token_env: Option<String>,
}

/// Checks an agent name.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Checks a token variable name: `NEXUS_A2A_TOKEN_` then 1-40 of A-Z, 0-9 and "_".
/// Security: a fixed prefix means an entry cannot make NEXUS send another secret (for example a cloud key) to an
/// agent (CWE-522).
pub fn valid_token_env(n: &str) -> bool {
    n.strip_prefix("NEXUS_A2A_TOKEN_")
        .is_some_and(|r| !r.is_empty() && r.len() <= 40 && r.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
}

impl Agent {
    fn to_json(&self) -> Value {
        json!({"name": self.name, "card_url": self.card_url, "key": to_hex(&self.key), "token_env": self.token_env})
    }

    fn from_json(v: &Value) -> Result<Agent, String> {
        let name = v.get("name").and_then(Value::as_str).filter(|n| valid_name(n)).ok_or("an entry has a bad name")?;
        let card_url = v.get("card_url").and_then(Value::as_str).ok_or("an entry has no card_url")?;
        check_url(card_url)?;
        let key = parse_key(v.get("key").and_then(Value::as_str).unwrap_or(""))?;
        let token_env = match v.get("token_env") {
            None | Some(Value::Null) => None,
            Some(Value::String(t)) if valid_token_env(t) => Some(t.clone()),
            _ => return Err("an entry has a bad token_env".into()),
        };
        Ok(Agent { name: name.to_string(), card_url: card_url.to_string(), key, token_env })
    }
}

/// The allow-list file under the data folder.
pub fn registry_path(data_dir: &Path) -> PathBuf {
    data_dir.join("a2a").join("agents.json")
}

/// Reads the allow-list; a missing file is an empty list.
/// Security: size-capped read; any bad entry refuses the whole file (fail closed, CWE-20, CWE-400).
pub fn load_agents(data_dir: &Path) -> Result<Vec<Agent>, String> {
    let text = fsutil::read_text_capped(&registry_path(data_dir), MAX_REGISTRY_BYTES).map_err(|_| "the A2A allow-list cannot be read".to_string())?;
    let Some(text) = text else { return Ok(vec![]) };
    let v: Value = serde_json::from_str(&text).map_err(|_| "the A2A allow-list is not JSON".to_string())?;
    if v.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("the A2A allow-list has an unknown version".into());
    }
    let arr = v.get("agents").and_then(Value::as_array).ok_or("the A2A allow-list has no agents array")?;
    if arr.len() > MAX_AGENTS {
        return Err("the A2A allow-list has too many agents".into());
    }
    let mut out: Vec<Agent> = vec![];
    for e in arr {
        let a = Agent::from_json(e)?;
        if out.iter().any(|o| o.name == a.name) {
            return Err("the A2A allow-list names an agent twice".into());
        }
        out.push(a);
    }
    Ok(out)
}

/// Writes the allow-list, owner-only, atomically.
pub fn save_agents(data_dir: &Path, agents: &[Agent]) -> Result<(), String> {
    let path = registry_path(data_dir);
    let dir = path.parent().ok_or("bad data folder")?;
    // SECURITY: owner-only folder and file; the pinned keys decide which agents are trusted (CWE-732).
    fsutil::ensure_private_dir(dir).map_err(|_| "the A2A folder cannot be made".to_string())?;
    let v = json!({"version": 1, "agents": agents.iter().map(Agent::to_json).collect::<Vec<_>>()});
    let text = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
    fsutil::write_file_atomic(&path, text.as_bytes()).map_err(|_| "the A2A allow-list cannot be written".to_string())
}

// ---------------------------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------------------------

/// `SendMessage` params for a new task.
/// @returns the params, or an error for an empty or oversized task or a bad tool name.
pub fn send_params(text: &str, project: Option<&str>, model: Option<&str>, tools: &[String], wait: bool, message_id: &str) -> Result<Value, String> {
    if text.trim().is_empty() || text.len() > MAX_TASK_BYTES {
        return Err(format!("the task must be 1 to {MAX_TASK_BYTES} bytes"));
    }
    let id_ok = |s: &str| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b));
    let mut nexus = Map::new();
    if let Some(p) = project {
        if !id_ok(p) {
            return Err("--project is not a project id".into());
        }
        nexus.insert("projectId".into(), json!(p));
    }
    if let Some(m) = model {
        if !id_ok(m) {
            return Err("--model is not a model name".into());
        }
        nexus.insert("model".into(), json!(m));
    }
    if !tools.is_empty() {
        if tools.len() > 32 || !tools.iter().all(|t| !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')) {
            return Err("--tools must be up to 32 tool names".into());
        }
        nexus.insert("tools".into(), json!(tools));
    }
    let mut msg = json!({"messageId": message_id, "role": "ROLE_USER", "parts": [{"text": text}]});
    if !nexus.is_empty() {
        msg["metadata"] = json!({"nexus": Value::Object(nexus)});
    }
    Ok(json!({"message": msg, "configuration": {"acceptedOutputModes": ["text/plain", "application/json"], "returnImmediately": !wait}}))
}

/// `SendMessage` params that answer a waiting write question.
pub fn decision_params(task: &str, approval: &str, sha256: &str, approve: bool, message_id: &str) -> Result<Value, String> {
    let ok = |s: &str| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok(task) || !ok(approval) {
        return Err("bad task or approval id".into());
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--sha256 must be 64 hex digits".into());
    }
    let decision = if approve { "approve" } else { "reject" };
    Ok(json!({"message": {"messageId": message_id, "role": "ROLE_USER", "taskId": task, "contextId": task,
        "parts": [{"data": {"decision": decision, "approvalId": approval, "argumentsSha256": sha256.to_ascii_lowercase()}}]},
        "configuration": {"returnImmediately": false}}))
}

/// A fresh message id from the operating system's random source.
fn message_id() -> String {
    let mut b = [0u8; 16];
    // SECURITY: CSPRNG (CWE-338); an id that cannot be made stops the request rather than reuse one.
    if getrandom::fill(&mut b).is_err() {
        return String::new();
    }
    format!("nexus-{}", to_hex(&b))
}

/// Builds the JSON-RPC 2.0 envelope.
pub fn rpc_body(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// Reads a JSON-RPC answer: the result, or the A2A error as a message for the person.
pub fn rpc_result(answer: &Value) -> Result<Value, String> {
    if let Some(e) = answer.get("error") {
        let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
        let msg = clean_remote(e.get("message").and_then(Value::as_str).unwrap_or(""), 300);
        return Err(format!("the agent refused ({code}): {msg}"));
    }
    answer.get("result").cloned().ok_or_else(|| "the agent's answer has no result".to_string())
}

/// Text lines describing a task for the terminal; every remote string is cleaned. `agent` is the allow-list name,
/// used for the answer command shown with a write question.
pub fn describe_task(task: &Value, agent: &str) -> String {
    let c = |v: Option<&Value>, n: usize| clean_remote(v.and_then(Value::as_str).unwrap_or(""), n);
    let t = task.get("task").unwrap_or(task);
    let id = c(t.get("id"), 128);
    let state = c(t.pointer("/status/state"), 64);
    let mut out = format!("task {id}\nstate {state}\n");
    if let Some(parts) = t.pointer("/status/message/parts").and_then(Value::as_array) {
        for p in parts.iter().take(8) {
            if let Some(tx) = p.get("text").and_then(Value::as_str) {
                out.push_str(&format!("[untrusted remote agent text]\n{}\n", clean_remote(tx, MAX_PRINT_CHARS)));
            }
            if let Some(d) = p.get("data").filter(|d| d.get("approvalId").is_some()) {
                let args = serde_json::to_string(d.get("arguments").unwrap_or(&Value::Null)).unwrap_or_default();
                out.push_str(&format!(
                    "the agent asks to run a write: tool {} ({})\n  arguments [untrusted]: {}\n  approval {}\n  arguments sha256 {}\n  expires {}\n",
                    c(d.get("tool"), 64),
                    c(d.get("access"), 32),
                    clean_remote(&args, 4000),
                    c(d.get("approvalId"), 128),
                    c(d.get("argumentsSha256"), 64),
                    c(d.get("expiresAt"), 64)
                ));
                // Only checked ids go into the suggested command, so it cannot carry remote shell text (CWE-78).
                let ap = c(d.get("approvalId"), 128);
                let sha = c(d.get("argumentsSha256"), 64);
                let safe = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                if safe(&id) && safe(&ap) && safe(&sha) {
                    out.push_str(&format!("  answer with: nexus a2a approve {agent} {id} --approval {ap} --sha256 {sha}   (or reject)\n"));
                }
            }
        }
    }
    if let Some(arts) = t.get("artifacts").and_then(Value::as_array) {
        for a in arts.iter().take(16) {
            for p in a.get("parts").and_then(Value::as_array).into_iter().flatten().take(8) {
                if let Some(tx) = p.get("text").and_then(Value::as_str) {
                    out.push_str(&format!("[untrusted remote agent answer]\n{}\n", clean_remote(tx, MAX_PRINT_CHARS)));
                }
            }
        }
    }
    out
}

/// A task as structured data for the desktop window (Develop › Agents & swarm › Outside agents): id, state, the
/// cleaned text lines (without the terminal answer hint) and the write question, if any. Every remote string is
/// cleaned and capped; `untrusted` tells the view to render it as text only.
/// Security: CWE-74, CWE-79, CWE-150 (remote text cleaned, never markup); OWASP LLM01.
pub fn task_view(task: &Value) -> Value {
    let t = task.get("task").unwrap_or(task);
    let c = |v: Option<&Value>, n: usize| clean_remote(v.and_then(Value::as_str).unwrap_or(""), n);
    let mut question = Value::Null;
    if let Some(parts) = t.pointer("/status/message/parts").and_then(Value::as_array) {
        if let Some(d) = parts.iter().take(8).find_map(|p| p.get("data").filter(|d| d.get("approvalId").is_some())) {
            let args = serde_json::to_string(d.get("arguments").unwrap_or(&Value::Null)).unwrap_or_default();
            question = json!({"approvalId": c(d.get("approvalId"), 128), "tool": c(d.get("tool"), 64),
                "access": c(d.get("access"), 32), "arguments": clean_remote(&args, 4000),
                "argumentsSha256": c(d.get("argumentsSha256"), 64), "expiresAt": c(d.get("expiresAt"), 64)});
        }
    }
    let text: String = describe_task(task, "").lines().filter(|l| !l.starts_with("  answer with:")).map(|l| format!("{l}\n")).collect();
    json!({"id": c(t.get("id"), 128), "state": c(t.pointer("/status/state"), 64), "text": text, "question": question, "untrusted": true})
}

/// A pinned key as 64 lowercase hex digits (for the person to compare with the agent's owner).
pub fn key_hex(key: &[u8; 32]) -> String {
    to_hex(key)
}

/// A fresh random message id for callers outside this module (empty if the random source failed).
pub fn new_message_id() -> String {
    message_id()
}

// ---------------------------------------------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------------------------------------------

// ---------------------------------------------------------------------------------------------------------------
// Federation agent directory (A2A-4a, nexus-p2p-network a2a_directory.go)
// ---------------------------------------------------------------------------------------------------------------

/// Most entries read from one directory (the hub keeps at most 512).
const MAX_DIR_ENTRIES: usize = 512;

/// One agent a hub lists: its member id, untrusted card name, card address and Ed25519 card key.
#[derive(Debug, Clone, PartialEq)]
pub struct DirEntry {
    pub id: String,
    pub name: String,
    pub card_url: String,
    pub key: [u8; 32],
}

/// The directory address of a NEXUS hub: its card's JSON-RPC address with `/a2a/v1` replaced by `/a2a/directory`.
/// Security: derived from the verified card, so it stays on the card's host (CWE-918).
pub fn directory_url(card: &Value, card_url: &url::Url) -> Result<url::Url, String> {
    let rpc = jsonrpc_url(card, card_url)?;
    let path = rpc.path().strip_suffix("/a2a/v1").ok_or("that agent is not a NEXUS gateway (no /a2a/v1 address)")?;
    let mut u = rpc.clone();
    u.set_path(&format!("{path}/a2a/directory"));
    u.set_query(None);
    Ok(u)
}

/// Checks a directory against the hub's pinned key and the clock, and returns its entries.
/// Security: same JWS EdDSA check as a card (CWE-347); refused once `expiresAt` has passed or when it claims more
/// than two hours of validity or a future issue time (CWE-294, CWE-613); every entry is re-checked (address rules
/// of `check_url`, 64-hex key, plain id) and its name cleaned (CWE-20, CWE-150). Any bad entry refuses the whole directory.
pub fn verify_directory(raw: &[u8], hub_key: &[u8; 32], now_unix: i64) -> Result<Vec<DirEntry>, String> {
    let doc = verify_card(raw, hub_key).map_err(|_| "the directory is not signed with the hub's pinned key".to_string())?;
    if doc.get("version").and_then(Value::as_i64) != Some(1) {
        return Err("the directory has an unknown version".into());
    }
    let issued = doc.get("issuedAt").and_then(Value::as_i64).ok_or("the directory has no issuedAt")?;
    let expires = doc.get("expiresAt").and_then(Value::as_i64).ok_or("the directory has no expiresAt")?;
    if expires <= now_unix || issued > now_unix + 300 || expires - issued > 7200 {
        return Err("the directory is expired or not yet valid (check this computer's clock)".into());
    }
    let list = doc.get("agents").and_then(Value::as_array).ok_or("the directory has no agents list")?;
    if list.len() > MAX_DIR_ENTRIES {
        return Err("the directory is too long".into());
    }
    let mut out = vec![];
    for e in list {
        let s = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("");
        let id = s("id");
        if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return Err("the directory has an entry with a bad id".into());
        }
        // https (or http on this computer only), no user info or fragment; the hub itself accepts https only.
        check_url(s("cardUrl"))?;
        out.push(DirEntry { id: id.to_string(), name: clean_remote(s("name"), 80), card_url: s("cardUrl").to_string(), key: parse_key(s("key"))? });
    }
    Ok(out)
}

/// The clock `verify_directory` uses, for tests that sign a current directory.
#[doc(hidden)]
pub fn now_unix_for_tests() -> i64 {
    now_unix()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The client's network side: one https-only client and one for this computer, a small runtime.
pub struct Net {
    remote: reqwest::Client,
    local: crate::local_http::LocalClient,
    rt: tokio::runtime::Runtime,
}

impl Net {
    /// @throws a message when the TLS backend or runtime cannot start.
    pub fn new() -> Result<Net, String> {
        let remote = reqwest::Client::builder()
            // SECURITY: never follow a redirect (CWE-601, CWE-918); https only with certificate checks (CWE-319, CWE-295).
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .user_agent("NEXUS-A2A")
            .timeout(TIMEOUT)
            .connect_timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| "the network client could not start".to_string())?;
        // SECURITY: the shared local client: this computer only, no proxy, no redirects (CWE-200, CWE-601).
        let local = crate::local_http::LocalClient::new(|b| b.user_agent("NEXUS-A2A").timeout(TIMEOUT))
            .map_err(|_| "the local client could not start".to_string())?;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| "could not start".to_string())?;
        Ok(Net { remote, local, rt })
    }

    /// Starts a request. Security: the address picks the client, so one on this computer never meets a proxy (CWE-200).
    fn request(&self, method: reqwest::Method, u: &url::Url) -> Result<reqwest::RequestBuilder, String> {
        if crate::local_http::is_local(u) {
            self.local.request(method, u).map_err(|e| e.to_string())
        } else {
            Ok(self.remote.request(method, u.clone()))
        }
    }

    /// One request; returns the status and the capped body.
    fn send(&self, req: reqwest::RequestBuilder) -> Result<(u16, Vec<u8>), String> {
        self.rt.block_on(async {
            let mut r = req.send().await.map_err(|_| "the agent did not answer".to_string())?;
            let status = r.status().as_u16();
            let mut body: Vec<u8> = vec![];
            // SECURITY: read at most MAX_ANSWER_BYTES whatever Content-Length says (CWE-400).
            while let Some(chunk) = r.chunk().await.map_err(|_| "the agent's answer was cut off".to_string())? {
                if body.len() + chunk.len() > MAX_ANSWER_BYTES {
                    return Err("the agent's answer is too large".to_string());
                }
                body.extend_from_slice(&chunk);
            }
            Ok((status, body))
        })
    }

    /// Asks the local runtime whether Offline Mode is off.
    /// Security: anything but an explicit `offline_mode: false` counts as on (fail closed; NIST SC-7).
    pub fn require_online(&self, runtime: &str) -> Result<(), String> {
        let u = check_url(runtime).ok().filter(is_loopback).ok_or("--runtime must be an address on this computer")?;
        let u = u.join("/v1/nexus/offline").map_err(|_| "bad --runtime".to_string())?;
        let off = match self.send(self.local.get(u).map_err(|e| e.to_string())?) {
            Ok((200, b)) => serde_json::from_slice::<Value>(&b).ok().and_then(|v| v.get("offline_mode").and_then(Value::as_bool)) == Some(false),
            _ => false,
        };
        if off {
            Ok(())
        } else {
            Err("Offline Mode is on, or the NEXUS runtime cannot be asked (start it, or pass --runtime); A2A stays off".into())
        }
    }

    /// Fetches and verifies an agent's card.
    pub fn card(&self, agent: &Agent) -> Result<(Value, url::Url), String> {
        let u = check_url(&agent.card_url)?;
        let (status, body) = self.send(self.request(reqwest::Method::GET, &u)?.header("Accept", "application/json"))?;
        if status != 200 {
            return Err(format!("the Agent Card answered HTTP {status}"));
        }
        Ok((verify_card(&body, &agent.key)?, u))
    }

    /// One JSON-RPC call to a verified card's JSON-RPC address.
    pub fn call(&self, agent: &Agent, method: &str, params: Value) -> Result<Value, String> {
        let (card, card_url) = self.card(agent)?;
        let endpoint = jsonrpc_url(&card, &card_url)?;
        let mut req = self
            .request(reqwest::Method::POST, &endpoint)?
            .header("A2A-Version", A2A_VERSION)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&rpc_body(1, method, params)).map_err(|e| e.to_string())?);
        req = with_token(req, agent)?;
        let (status, body) = self.send(req)?;
        let answer: Value = serde_json::from_slice(&body).map_err(|_| format!("the agent answered HTTP {status} without JSON"))?;
        rpc_result(&answer)
    }
}

impl Net {
    /// Fetches a hub's agent directory and checks it with the hub's pinned key (A2A-4a).
    pub fn directory(&self, hub: &Agent) -> Result<Vec<DirEntry>, String> {
        let (card, card_url) = self.card(hub)?;
        let u = directory_url(&card, &card_url)?;
        let req = with_token(self.request(reqwest::Method::GET, &u)?.header("Accept", "application/json"), hub)?;
        let (status, body) = self.send(req)?;
        if status != 200 {
            return Err(format!("the hub's directory answered HTTP {status} (is GATEWAY_A2A_DIRECTORY on?)"));
        }
        verify_directory(&body, &hub.key, now_unix())
    }
}

/// Adds the agent's bearer token, if it needs one.
/// Security: the token comes from the environment at call time and is never stored or printed (CWE-522, CWE-532).
fn with_token(req: reqwest::RequestBuilder, agent: &Agent) -> Result<reqwest::RequestBuilder, String> {
    match &agent.token_env {
        Some(var) => {
            let tok = std::env::var(var).map_err(|_| format!("set {var} to the agent's token"))?;
            Ok(req.bearer_auth(tok))
        }
        None => Ok(req),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------------------------------------------

/// Whether `NEXUS_A2A_CLIENT` switches A2A on in this process (no network).
pub fn gate_on() -> bool {
    matches!(std::env::var(ENV_GATE).as_deref().map(str::trim), Ok("1" | "on" | "true"))
}

/// Entry point for `nexus a2a`. @param args the arguments after "a2a". @param data_dir the NEXUS data folder.
/// @returns the exit code: 0 done, 1 refused or failed, 2 bad usage.
pub fn cli_main(args: &[String], data_dir: Option<&Path>) -> u8 {
    match run(args, data_dir) {
        Ok(text) => {
            print!("{text}");
            0
        }
        Err((code, e)) => {
            eprintln!("nexus a2a: {e}");
            code
        }
    }
}

type CliErr = (u8, String);

fn usage_err(m: impl Into<String>) -> CliErr {
    (2, m.into())
}

fn run(args: &[String], data_dir: Option<&Path>) -> Result<String, CliErr> {
    let mut pos: Vec<String> = vec![];
    let mut opts: std::collections::HashMap<&'static str, String> = Default::default();
    let mut no_wait = false;
    let valued = ["--card", "--key", "--token-env", "--project", "--model", "--tools", "--approval", "--sha256", "--runtime", "--as"];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-h" || a == "--help" {
            return Ok(USAGE.to_string());
        }
        if let Some(k) = valued.iter().find(|k| **k == a) {
            let v = args.get(i + 1).ok_or_else(|| usage_err(format!("{a} needs a value")))?;
            opts.insert(k, v.clone());
            i += 2;
            continue;
        }
        if a == "--no-wait" {
            no_wait = true;
        } else if a.starts_with("--nexus-data-dir=") {
        } else if a.starts_with("--") {
            return Err(usage_err(format!("unknown option {a}")));
        } else {
            pos.push(a.to_string());
        }
        i += 1;
    }
    let Some(cmd) = pos.first().cloned() else { return Ok(USAGE.to_string()) };
    let data_dir = data_dir.ok_or_else(|| (1, "cannot tell where the NEXUS data folder is; pass --nexus-data-dir=PATH".to_string()))?;
    let mut agents = load_agents(data_dir).map_err(|e| (1, e))?;
    let find = |agents: &[Agent], n: Option<&String>| -> Result<Agent, CliErr> {
        let n = n.ok_or_else(|| usage_err("name the agent"))?;
        agents.iter().find(|a| &a.name == n).cloned().ok_or_else(|| (1, format!("{} is not on the A2A allow-list (nexus a2a add)", clean_remote(n, 40))))
    };
    // Local commands need no network and work with the switch off.
    match cmd.as_str() {
        "list" => {
            let mut out = String::new();
            if agents.is_empty() {
                out.push_str("no agents on the A2A allow-list\n");
            }
            for a in &agents {
                out.push_str(&format!("{}  {}  key {}…  token {}\n", a.name, a.card_url, &to_hex(&a.key)[..16], a.token_env.as_deref().unwrap_or("none")));
            }
            if !gate_on() {
                out.push_str(&format!("(A2A is off: set {ENV_GATE}=1 to use these agents)\n"));
            }
            return Ok(out);
        }
        "remove" => {
            let a = find(&agents, pos.get(1))?;
            agents.retain(|x| x.name != a.name);
            save_agents(data_dir, &agents).map_err(|e| (1, e))?;
            return Ok(format!("removed {}\n", a.name));
        }
        "add" | "card" | "send" | "get" | "tasks" | "cancel" | "approve" | "reject" | "directory" | "adopt" => {}
        other => return Err(usage_err(format!("unknown command {} (see --help)", clean_remote(other, 40)))),
    }
    // SECURITY: network commands are off unless switched on, and never in Offline Mode (D1, NIST CM-7, SC-7).
    if !gate_on() {
        return Err((1, format!("A2A is off; set {ENV_GATE}=1 to use it")));
    }
    let net = Net::new().map_err(|e| (1, e))?;
    net.require_online(opts.get("--runtime").map(String::as_str).unwrap_or(DEFAULT_RUNTIME)).map_err(|e| (1, e))?;
    let need_id = |n: usize| -> Result<String, CliErr> { pos.get(n).cloned().ok_or_else(|| usage_err("give the task id")) };
    match cmd.as_str() {
        "add" => {
            let name = pos.get(1).ok_or_else(|| usage_err("name the agent"))?;
            if !valid_name(name) {
                return Err(usage_err("the name must be 1-32 of a-z, 0-9 and -"));
            }
            if agents.iter().any(|a| &a.name == name) {
                return Err((1, format!("{name} is already on the allow-list (remove it first)")));
            }
            if agents.len() >= MAX_AGENTS {
                return Err((1, "the allow-list is full".into()));
            }
            let card_url = opts.get("--card").ok_or_else(|| usage_err("--card URL is needed"))?;
            check_url(card_url).map_err(usage_err)?;
            let key = parse_key(opts.get("--key").map(String::as_str).unwrap_or("")).map_err(usage_err)?;
            let token_env = match opts.get("--token-env") {
                Some(t) if valid_token_env(t) => Some(t.clone()),
                Some(_) => return Err(usage_err("--token-env must be NEXUS_A2A_TOKEN_ then A-Z, 0-9 or _")),
                None => None,
            };
            let agent = Agent { name: name.clone(), card_url: card_url.clone(), key, token_env };
            // SECURITY: an agent joins the list only after its card verifies with the key the person gave (D5).
            let (card, cu) = net.card(&agent).map_err(|e| (1, e))?;
            jsonrpc_url(&card, &cu).map_err(|e| (1, e))?;
            let agent_name = clean_remote(card.get("name").and_then(Value::as_str).unwrap_or(""), 80);
            agents.push(agent);
            save_agents(data_dir, &agents).map_err(|e| (1, e))?;
            Ok(format!("added {name} (card name [untrusted]: {agent_name}); its card is signed with the pinned key\n"))
        }
        "card" => {
            let a = find(&agents, pos.get(1))?;
            let (card, _) = net.card(&a).map_err(|e| (1, e))?;
            let c = |p: &str, n: usize| clean_remote(card.pointer(p).and_then(Value::as_str).unwrap_or(""), n);
            let mut out = format!("card of {} (signature checked with the pinned key)\nname [untrusted] {}\ndescription [untrusted] {}\nversion {}\n", a.name, c("/name", 80), c("/description", 400), c("/version", 40));
            for s in card.get("skills").and_then(Value::as_array).into_iter().flatten().take(32) {
                out.push_str(&format!("skill {} [untrusted]: {}\n", clean_remote(s.get("id").and_then(Value::as_str).unwrap_or(""), 64), clean_remote(s.get("description").and_then(Value::as_str).unwrap_or(""), 300)));
            }
            Ok(out)
        }
        "send" => {
            let a = find(&agents, pos.get(1))?;
            let text = pos.get(2).ok_or_else(|| usage_err("give the task as one quoted argument"))?;
            let tools: Vec<String> = opts.get("--tools").map(|t| t.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
            let mid = message_id();
            if mid.is_empty() {
                return Err((1, "no random message id could be made".into()));
            }
            let p = send_params(text, opts.get("--project").map(String::as_str), opts.get("--model").map(String::as_str), &tools, !no_wait, &mid).map_err(usage_err)?;
            let r = net.call(&a, "SendMessage", p).map_err(|e| (1, e))?;
            Ok(describe_task(&r, &a.name))
        }
        "get" => {
            let a = find(&agents, pos.get(1))?;
            let r = net.call(&a, "GetTask", json!({"id": need_id(2)?})).map_err(|e| (1, e))?;
            Ok(describe_task(&r, &a.name))
        }
        "tasks" => {
            let a = find(&agents, pos.get(1))?;
            let r = net.call(&a, "ListTasks", json!({"pageSize": 50})).map_err(|e| (1, e))?;
            let mut out = String::new();
            for t in r.get("tasks").and_then(Value::as_array).into_iter().flatten().take(50) {
                out.push_str(&format!("{}  {}\n", clean_remote(t.get("id").and_then(Value::as_str).unwrap_or(""), 128), clean_remote(t.pointer("/status/state").and_then(Value::as_str).unwrap_or(""), 64)));
            }
            if out.is_empty() {
                out.push_str("no tasks\n");
            }
            Ok(out)
        }
        "cancel" => {
            let a = find(&agents, pos.get(1))?;
            let r = net.call(&a, "CancelTask", json!({"id": need_id(2)?})).map_err(|e| (1, e))?;
            Ok(describe_task(&r, &a.name))
        }
        "approve" | "reject" => {
            let a = find(&agents, pos.get(1))?;
            let approval = opts.get("--approval").ok_or_else(|| usage_err("--approval ID is needed"))?;
            let sha = opts.get("--sha256").ok_or_else(|| usage_err("--sha256 HEX is needed (the arguments digest shown with the question)"))?;
            let mid = message_id();
            if mid.is_empty() {
                return Err((1, "no random message id could be made".into()));
            }
            let p = decision_params(&need_id(2)?, approval, sha, cmd == "approve", &mid).map_err(usage_err)?;
            let r = net.call(&a, "SendMessage", p).map_err(|e| (1, e))?;
            Ok(describe_task(&r, &a.name))
        }
        "directory" => {
            let hub = find(&agents, pos.get(1))?;
            let list = net.directory(&hub).map_err(|e| (1, e))?;
            let mut out = format!("agents listed by {} (directory signed with its pinned key; names are untrusted)\n", hub.name);
            for e in &list {
                out.push_str(&format!("{}  {}  {}  key {}…\n", e.id, e.name, e.card_url, &to_hex(&e.key)[..16]));
            }
            if list.is_empty() {
                out.push_str("no agents listed\n");
            }
            out.push_str("add one with: nexus a2a adopt HUB MEMBER_ID --as NAME\n");
            Ok(out)
        }
        "adopt" => {
            let hub = find(&agents, pos.get(1))?;
            let id = pos.get(2).ok_or_else(|| usage_err("give the member id from nexus a2a directory"))?;
            let name = opts.get("--as").ok_or_else(|| usage_err("--as NAME is needed"))?;
            if !valid_name(name) {
                return Err(usage_err("the name must be 1-32 of a-z, 0-9 and -"));
            }
            if agents.iter().any(|a| &a.name == name) {
                return Err((1, format!("{name} is already on the allow-list (remove it first)")));
            }
            if agents.len() >= MAX_AGENTS {
                return Err((1, "the allow-list is full".into()));
            }
            let token_env = match opts.get("--token-env") {
                Some(t) if valid_token_env(t) => Some(t.clone()),
                Some(_) => return Err(usage_err("--token-env must be NEXUS_A2A_TOKEN_ then A-Z, 0-9 or _")),
                None => None,
            };
            let entry = net.directory(&hub).map_err(|e| (1, e))?.into_iter().find(|e| &e.id == id).ok_or_else(|| (1, format!("{} is not in {}'s directory", clean_remote(id, 64), hub.name)))?;
            let agent = Agent { name: name.clone(), card_url: entry.card_url.clone(), key: entry.key, token_env };
            // SECURITY: the member's own card must verify with the listed key before it is saved (CWE-347).
            let (card, cu) = net.card(&agent).map_err(|e| (1, e))?;
            jsonrpc_url(&card, &cu).map_err(|e| (1, e))?;
            agents.push(agent);
            save_agents(data_dir, &agents).map_err(|e| (1, e))?;
            Ok(format!("added {name} from {}'s directory (member {}, card name [untrusted]: {}); its card is signed with the listed key\n", hub.name, entry.id, entry.name))
        }
        _ => Err(usage_err("unknown command")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A card signed by the Go gateway (nexus-p2p-network a2a.go, fixed test seed 1..32), for signer/verifier interop.
    const GO_CARD: &str = include_str!("../tests/fixtures/a2a/go_card.json");
    const GO_KEY: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";

    #[test]
    fn jcs_matches_rfc8785() {
        // RFC 8785 3.2.3 sort order is by UTF-16 code units; escapes per 3.2.2.2.
        let v: Value = serde_json::from_str(r#"{"\u20ac":1,"\r":2,"\ud83d\ude00":3,"1":4,"\u0080":5,"\u00f6":6,"a":"x\u0001\"\\\n/é"}"#).unwrap();
        assert_eq!(canonical_json(&v).unwrap(), "{\"\\r\":2,\"1\":4,\"a\":\"x\\u0001\\\"\\\\\\n/é\",\"\u{80}\":5,\"ö\":6,\"€\":1,\"😀\":3}");
        assert!(canonical_json(&json!({"x": 1.5})).is_err());
        assert_eq!(canonical_json(&json!([null, true, -7, {"b": [], "a": {}}])).unwrap(), "[null,true,-7,{\"a\":{},\"b\":[]}]");
    }

    #[test]
    fn verifies_a_go_gateway_card_and_refuses_tampering() {
        let key = parse_key(GO_KEY).unwrap();
        let card = verify_card(GO_CARD.trim().as_bytes(), &key).expect("Go-signed card verifies in Rust");
        assert_eq!(card["name"], "NEXUS P2P gateway é中");
        // Same card with whitespace and reordered keys still verifies (canonical form is recomputed).
        let pretty = serde_json::to_string_pretty(&card).unwrap();
        assert!(verify_card(pretty.as_bytes(), &key).is_ok());
        let tampered = GO_CARD.replace("gw.example.test/base/a2a/v1", "attacker.example/a2a/v1");
        assert!(verify_card(tampered.as_bytes(), &key).is_err());
        let mut other = key;
        other[0] ^= 1;
        assert!(verify_card(GO_CARD.as_bytes(), &other).is_err());
        // alg confusion / unsigned cards are refused.
        let mut c2 = card.clone();
        c2["signatures"] = json!([{"protected": URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#), "signature": ""}]);
        assert!(verify_card(serde_json::to_vec(&c2).unwrap().as_slice(), &key).is_err());
        c2.as_object_mut().unwrap().remove("signatures");
        assert!(verify_card(serde_json::to_vec(&c2).unwrap().as_slice(), &key).is_err());
    }

    #[test]
    fn directory_address_follows_the_verified_card() {
        let card = json!({"supportedInterfaces": [{"url": "https://gw.example.test/base/a2a/v1", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]});
        let cu = check_url("https://gw.example.test/base/.well-known/agent-card.json").unwrap();
        assert_eq!(directory_url(&card, &cu).unwrap().as_str(), "https://gw.example.test/base/a2a/directory");
        let other = json!({"supportedInterfaces": [{"url": "https://gw.example.test/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]});
        assert!(directory_url(&other, &cu).is_err());
        // An unsigned or garbage directory is refused whatever it says.
        assert!(verify_directory(b"{\"version\":1,\"agents\":[]}", &[1u8; 32], 0).is_err());
    }

    #[test]
    fn jsonrpc_address_must_be_on_the_card_host() {
        let card: Value = serde_json::from_str(GO_CARD).unwrap();
        let home = url::Url::parse("https://gw.example.test/.well-known/agent-card.json").unwrap();
        assert_eq!(jsonrpc_url(&card, &home).unwrap().as_str(), "https://gw.example.test/base/a2a/v1");
        let elsewhere = url::Url::parse("https://other.example/.well-known/agent-card.json").unwrap();
        assert!(jsonrpc_url(&card, &elsewhere).is_err());
        let old = json!({"supportedInterfaces": [{"protocolBinding": "JSONRPC", "protocolVersion": "0.3", "url": "https://gw.example.test/x"}]});
        assert!(jsonrpc_url(&old, &home).is_err());
    }

    #[test]
    fn addresses_names_and_keys_are_checked() {
        assert!(check_url("https://a.example/x").is_ok());
        assert!(check_url("http://127.0.0.1:9/x").is_ok());
        assert!(check_url("http://a.example/x").is_err());
        assert!(check_url("https://u:p@a.example/").is_err());
        assert!(check_url("ftp://a.example/").is_err());
        assert!(valid_name("gw-1") && !valid_name("GW") && !valid_name("") && !valid_name(&"a".repeat(33)));
        assert!(valid_token_env("NEXUS_A2A_TOKEN_GW") && !valid_token_env("OPENAI_API_KEY") && !valid_token_env("NEXUS_A2A_TOKEN_"));
        assert!(parse_key("zz").is_err() && parse_key(GO_KEY).is_ok());
    }

    #[test]
    fn remote_text_is_cleaned() {
        assert_eq!(clean_remote("ok\u{1b}[2Jx\u{202e}y\u{200b}z\n\t!", 100), "ok[2Jxyz\n\t!");
        assert!(clean_remote(&"a".repeat(50), 10).ends_with("[cut]"));
        let t = json!({"id": "run_1;rm\u{1b}", "status": {"state": "TASK_STATE_INPUT_REQUIRED", "message": {"parts": [
            {"text": "need ok"}, {"data": {"approvalId": "ap1", "tool": "write_file", "access": "write", "arguments": {"path": "a"}, "argumentsSha256": "ab"}}]}}});
        let d = describe_task(&t, "gw");
        assert!(d.contains("task run_1;rm\n") && d.contains("[untrusted remote agent text]") && d.contains("approval ap1") && d.contains("tool write_file (write)"), "{d}");
        // The id holds ";", so no answer command is suggested for it.
        assert!(!d.contains("answer with"), "{d}");
    }

    #[test]
    fn request_bodies_are_allow_listed() {
        let p = send_params("do it", Some("prj-1"), Some("qwen2.5:7b"), &["list_files".into()], true, "m1").unwrap();
        assert_eq!(p["message"]["metadata"]["nexus"]["tools"][0], "list_files");
        assert_eq!(p["configuration"]["returnImmediately"], false);
        assert!(send_params("", None, None, &[], true, "m").is_err());
        assert!(send_params("x", Some("a b"), None, &[], true, "m").is_err());
        assert!(send_params("x", None, None, &["rm -rf".into()], true, "m").is_err());
        let d = decision_params("run_1", "ap1", &"A".repeat(64), true, "m2").unwrap();
        assert_eq!(d["message"]["parts"][0]["data"]["decision"], "approve");
        assert_eq!(d["message"]["parts"][0]["data"]["argumentsSha256"], "a".repeat(64));
        assert!(decision_params("run_1", "ap1", "short", false, "m").is_err());
        assert!(rpc_result(&json!({"error": {"code": -32001, "message": "Task not found"}})).unwrap_err().contains("-32001"));
    }

    #[test]
    fn allow_list_round_trips_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!("nexus-a2a-reg-{}-{}", std::process::id(), message_id()));
        let a = Agent { name: "gw".into(), card_url: "https://gw.example.test/.well-known/agent-card.json".into(), key: parse_key(GO_KEY).unwrap(), token_env: Some("NEXUS_A2A_TOKEN_GW".into()) };
        assert_eq!(load_agents(&dir).unwrap(), vec![]);
        save_agents(&dir, std::slice::from_ref(&a)).unwrap();
        assert_eq!(load_agents(&dir).unwrap(), vec![a]);
        let raw = std::fs::read_to_string(registry_path(&dir)).unwrap();
        assert!(raw.contains("\"token_env\": \"NEXUS_A2A_TOKEN_GW\""), "{raw}");
        std::fs::write(registry_path(&dir), raw.replace("NEXUS_A2A_TOKEN_GW", "AWS_SECRET_ACCESS_KEY")).unwrap();
        assert!(load_agents(&dir).is_err(), "a token variable outside NEXUS_A2A_TOKEN_* is refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clean_write_question_gets_the_answer_command() {
        let t = json!({"task": {"id": "run_1", "status": {"state": "TASK_STATE_INPUT_REQUIRED", "message": {"parts": [
            {"data": {"approvalId": "ap_1", "tool": "write_file", "access": "write", "arguments": {}, "argumentsSha256": "ab12"}}]}}}});
        assert!(describe_task(&t, "gw").contains("answer with: nexus a2a approve gw run_1 --approval ap_1 --sha256 ab12"));
    }
}
