//! orch -- a Dev-Orchestrator's slot board, for the desktop app's Gateway view (ADR-039 M4;
//! docs/features/dev-orchestrator.md).
//!
//! Purpose: a gateway set up with `--role dev-orchestrator` (or the app's Dev-Orchestrator switch) holds helpers'
//! nodes in capped slot pools and measures each one before it gets work. This module reads its board through the
//! gateway's admin API on this machine, `GET /v1/admin/orchestrator/slots`, and turns it into fixed types the view
//! shows: each pool's places in use and its cap, the tools places per OS, every slot node's state, the recent
//! refusals and the blocked keys. The owner can lift a block or free a slot node's place
//! ([`Admin::slot_action`]: `POST /v1/admin/orchestrator/slots/unblock` or `/release`, peer id checked first).
//!
//! Inputs and trust boundaries: the gateway's answer (our own stack, but parsed as untrusted text into fixed types,
//! size-capped by [`crate::admin`]). Node names, pools and reasons inside it are claims or text from other people's
//! nodes: every string is cut to a bounded length with control characters removed, lists are bounded, and the view
//! shows them as text only (CWE-79, CWE-117, CWE-400). An entry whose peer id is not 40 lowercase hex is dropped.
//! Security: the call goes through [`crate::admin::Admin`], so TLS to the stack's own CA only, no proxy, and the
//! admin key only in the Authorization header (NIST SC-8, CWE-295, CWE-522); errors never carry the body (CWE-209).
//! Dependencies: serde / serde_json (already used by the crate).

use crate::admin::{peer_id_ok, Admin, AdminError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// Most slot nodes kept from one answer. The gateway holds at most twice the sum of all places (about 300); this is
/// a generous bound against a damaged answer (CWE-400).
const MAX_NODES: usize = 1024;
/// Most refusals kept (the gateway keeps 32).
const MAX_RECENT: usize = 64;
/// Most pools or counters kept in one map.
const MAX_KEYS: usize = 64;
/// Most blocked keys kept (the gateway lists at most 100).
const MAX_BLOCKED: usize = 200;

/// One slot node on the board.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct SlotNode {
    /// The node's peer id (40 lowercase hex).
    pub peer_id: String,
    /// The name the node gave (a claim).
    pub node_name_claimed: String,
    /// `held`, `measuring` or `standby`.
    pub state: String,
    /// The model pool it holds a place in (empty when none: tools only, or waiting).
    pub pool: String,
    /// The tools places it holds, by OS.
    pub tools: Vec<String>,
    /// The pool it claimed and the size it claimed, in billions of parameters.
    pub claimed_pool: String,
    pub claimed_params_b: f64,
    /// The OSes it offered tools for.
    pub claimed_tools: Vec<String>,
    /// The size the gateway measured (0 until measured).
    pub measured_params_b: f64,
    /// When it got its place, and when it last did work (RFC 3339).
    pub since: String,
    pub last_work: String,
}

/// One refusal or block, newest last.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct SlotEvent {
    pub at: String,
    pub peer_id: String,
    pub reason: String,
}

/// One blocked node key, newest first.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct SlotBlock {
    pub peer_id: String,
    /// The gateway's reason (a fixed text it built).
    pub reason: String,
    /// When it was blocked, and until when (RFC 3339; empty = until the owner lifts it).
    pub at: String,
    pub until: String,
}

/// What the owner can do to a slot node from the board.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotAction {
    /// Lift the block on a key.
    Unblock,
    /// Free the node's place for a waiting node; it is held back for a 10-minute cool-down.
    Release,
}

/// The whole board.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct SlotBoard {
    /// Pool or `tools` / `tools_per_os` to its cap.
    pub caps: BTreeMap<String, i64>,
    /// Pool, `tools` or `tools_<os>` to the places in use.
    pub used: BTreeMap<String, i64>,
    /// What the advert announces as free (pools, swarm entries, tools per OS).
    pub open_slots: BTreeMap<String, i64>,
    pub nodes: Vec<SlotNode>,
    pub recent: Vec<SlotEvent>,
    /// Keys blocked now (over-claims until the owner lifts them, other failures for a 10-minute cool-down).
    pub blocked_keys: i64,
    /// The blocked keys themselves (newer gateways only; empty otherwise).
    pub blocked: Vec<SlotBlock>,
}

/// Keeps at most `max` characters of `s`, without control characters. SECURITY: CWE-117, CWE-400.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Keeps a bounded, non-negative counter map with short, plain keys.
fn clean_counts(m: &mut BTreeMap<String, i64>) {
    m.retain(|k, v| {
        k.len() <= 32
            && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            && (0..=100_000).contains(v)
    });
    while m.len() > MAX_KEYS {
        let last = m.keys().next_back().cloned().unwrap_or_default();
        m.remove(&last);
    }
}

/// A size in billions of parameters, kept only when finite and in range (else 0).
fn clean_size(b: f64) -> f64 {
    if b.is_finite() && (0.0..100_000.0).contains(&b) {
        b
    } else {
        0.0
    }
}

/// Parses the slot board answer and keeps only well-formed, bounded entries.
///
/// * `body` -- the answer of `GET /v1/admin/orchestrator/slots`.
///
/// Errors: [`AdminError::Answer`] when the body is not the board's JSON shape.
/// Security: see the module notes (CWE-20, CWE-79, CWE-117, CWE-400).
pub fn parse_slot_board(body: &str) -> Result<SlotBoard, AdminError> {
    let mut b: SlotBoard = serde_json::from_str(body).map_err(|_| AdminError::Answer)?;
    clean_counts(&mut b.caps);
    clean_counts(&mut b.used);
    clean_counts(&mut b.open_slots);
    // SECURITY: an entry without a well-formed peer id is dropped, so nothing is shown or offered for it (CWE-20).
    b.nodes.retain(|n| peer_id_ok(&n.peer_id));
    b.nodes.truncate(MAX_NODES);
    for n in &mut b.nodes {
        n.node_name_claimed = clean(&n.node_name_claimed, 80);
        n.state = match n.state.as_str() {
            "held" | "measuring" | "standby" => n.state.clone(),
            _ => "unknown".into(),
        };
        n.pool = clean(&n.pool, 32);
        n.claimed_pool = clean(&n.claimed_pool, 32);
        n.tools.truncate(8);
        n.claimed_tools.truncate(8);
        for t in n.tools.iter_mut().chain(n.claimed_tools.iter_mut()) {
            *t = clean(t, 16);
        }
        n.claimed_params_b = clean_size(n.claimed_params_b);
        n.measured_params_b = clean_size(n.measured_params_b);
        n.since = clean(&n.since, 40);
        n.last_work = clean(&n.last_work, 40);
    }
    b.recent.retain(|e| peer_id_ok(&e.peer_id));
    let skip = b.recent.len().saturating_sub(MAX_RECENT);
    b.recent.drain(..skip);
    for e in &mut b.recent {
        e.at = clean(&e.at, 40);
        e.reason = clean(&e.reason, 200);
    }
    b.blocked_keys = b.blocked_keys.clamp(0, 1_000_000);
    // SECURITY: as the refusals: only well-formed peer ids, bounded, cleaned text (CWE-20, CWE-117, CWE-400).
    b.blocked.retain(|x| peer_id_ok(&x.peer_id));
    b.blocked.truncate(MAX_BLOCKED);
    for x in &mut b.blocked {
        x.reason = clean(&x.reason, 200);
        x.at = clean(&x.at, 40);
        x.until = clean(&x.until, 40);
    }
    Ok(b)
}

impl Admin {
    /// Reads a Dev-Orchestrator's slot board. A plain gateway answers 404 ([`AdminError::Status`]).
    pub fn slot_board(&self) -> Result<SlotBoard, AdminError> {
        parse_slot_board(&self.send("GET", "/v1/admin/orchestrator/slots", None)?)
    }

    /// Lifts a key's block or frees a slot node's place (the owner's own choice on the board).
    ///
    /// * `action` -- [`SlotAction::Unblock`] or [`SlotAction::Release`].
    /// * `peer_id` -- 40 lowercase hex; anything else is refused before any request ([`AdminError::Invalid`]).
    ///
    /// Errors: [`AdminError::Status`] 404 when the key is not blocked or the node is not on the board.
    /// Security: the path is one of two fixed strings and the body is built with serde_json, so nothing from the
    /// webview reaches the request line (CWE-20, CWE-74); the admin key stays in Rust (CWE-522).
    pub fn slot_action(&self, action: SlotAction, peer_id: &str) -> Result<(), AdminError> {
        if !peer_id_ok(peer_id) {
            return Err(AdminError::Invalid("that is not a node's peer id"));
        }
        let path = match action {
            SlotAction::Unblock => "/v1/admin/orchestrator/slots/unblock",
            SlotAction::Release => "/v1/admin/orchestrator/slots/release",
        };
        self.send(
            "POST",
            path,
            Some(json!({ "peer_id": peer_id }).to_string()),
        )
        .map(|_| ())
    }
}
