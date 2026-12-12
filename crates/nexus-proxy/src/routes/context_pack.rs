// =============================================================================
// File: crates/nexus-proxy/src/routes/context_pack.rs
// Purpose: `POST /v1/nexus/context/pack` (fourth mode CAP-555, 2026-12-07): direct HTTP access to
//          the deterministic 6-section context packer (`nexus_packer::ContextPacker::pack_prompt`)
//          for agent frameworks that use NEXUS as a state backend. Returns the six sections, the
//          assembled prompt, the KV-prefix `prefix_hash` (SHA-256 of sections 1-3), the active
//          ToolCard ids and a token budget breakdown. Nothing is sent to a model.
// Inputs:  JSON body {session_id, query, turns[{role, content}], system_instructions?,
//          word_budget?, token_budget?, top_k_tools?}. Untrusted.
// Outputs: JSON (see `ContextPackResponse`).
// Trust boundary: HTTP client -> proxy. The store is read (task graph, tool cards); the only
//          write the packer can make is none here (no virtual tools are executed).
// Security controls:
//   - CWE-400: body capped per route (256 KiB); at most 64 turns, 32 KiB per turn, 8 KiB query,
//     8 KiB system instructions; budgets clamped to the packer's documented ranges.
//   - CWE-20 / NIST SI-10: session id 1..128 of [A-Za-z0-9_.:-]; roles allow-listed.
//   - CWE-209: errors are fixed messages; store errors map through ProxyError.
//   - NIST SC-13: prefix hash is SHA-256 inside nexus-packer (FIPS 180-4 algorithm).
// Dependencies: nexus-packer, nexus-airlock (token estimate), serde. No new crates.
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use nexus_packer::{ContextPacker, PackerConfig};
use serde::{Deserialize, Serialize};

use crate::error::ProxyError;
use crate::server::AppState;

/// Body cap for the route (CWE-400).
pub const CONTEXT_PACK_MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_TURNS: usize = 64;
const MAX_TURN_BYTES: usize = 32 * 1024;
const MAX_QUERY_BYTES: usize = 8 * 1024;
const MAX_SYSTEM_BYTES: usize = 8 * 1024;

/// One working-memory turn sent by the caller.
#[derive(Debug, Clone, Deserialize)]
pub struct PackTurn {
    /// `user`, `assistant`, `tool` or `system`.
    pub role: String,
    /// Turn text.
    pub content: String,
}

/// Request body for `POST /v1/nexus/context/pack`.
#[derive(Debug, Clone, Deserialize)]
pub struct ContextPackRequest {
    /// Session whose task graph fills sections 2-3.
    pub session_id: String,
    /// Active query (also scanned for `NEED_CAPABILITY:` intents).
    #[serde(default)]
    pub query: String,
    /// Working-memory turns, oldest first.
    #[serde(default)]
    pub turns: Vec<PackTurn>,
    /// Optional section 1 override.
    pub system_instructions: Option<String>,
    /// Words allowed in section 6 (16..=4096, default 500).
    pub word_budget: Option<usize>,
    /// Tokens allowed in section 6 (64..=8192, default 650).
    pub token_budget: Option<usize>,
    /// ToolCards summarised in section 5 (1..=32, default 5).
    pub top_k_tools: Option<usize>,
}

/// Estimated tokens per section plus the section-6 budget that was enforced.
#[derive(Debug, Clone, Serialize)]
pub struct TokenBreakdown {
    pub system_instructions: usize,
    pub goal_and_constraints: usize,
    pub stable_task_graph_slice: usize,
    pub episodic_concepts: usize,
    pub available_tool_engrams: usize,
    pub dynamic_working_memory: usize,
    pub total: usize,
    pub working_memory_word_budget: usize,
    pub working_memory_token_budget: usize,
    pub working_memory_words: usize,
}

/// Response body.
#[derive(Debug, Clone, Serialize)]
pub struct ContextPackResponse {
    pub sections: [String; 6],
    pub full_prompt: String,
    pub prefix_hash: String,
    pub tool_card_ids: Vec<String>,
    pub mounted_tool_schemas: usize,
    pub kept_turns: usize,
    pub tokens: TokenBreakdown,
}

fn valid_session(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// `POST /v1/nexus/context/pack` handler.
///
/// Validates the body, builds a fresh `ContextPacker` (per request; no shared mutable state),
/// pushes the turns, packs, and reports. Deterministic: the same body and store give the same
/// sections and `prefix_hash`.
///
/// Errors: 400 with a fixed message on any invalid field; store errors as `ProxyError`.
/// Security: see the file header (CWE-400, CWE-20, CWE-209).
pub async fn context_pack_handler(
    State(state): State<AppState>,
    Json(req): Json<ContextPackRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let bad = |m: &str| Err(ProxyError::BadRequest(m.to_string()));
    if !valid_session(&req.session_id) {
        return bad("Invalid session_id");
    }
    if req.query.len() > MAX_QUERY_BYTES {
        return bad("query too long");
    }
    if req.turns.len() > MAX_TURNS {
        return bad("too many turns");
    }
    for t in &req.turns {
        // SECURITY: role allow-list (CWE-20); bounded content (CWE-400).
        if !matches!(t.role.as_str(), "user" | "assistant" | "tool" | "system") {
            return bad("invalid role");
        }
        if t.content.len() > MAX_TURN_BYTES {
            return bad("turn too long");
        }
    }
    if req
        .system_instructions
        .as_ref()
        .is_some_and(|s| s.len() > MAX_SYSTEM_BYTES)
    {
        return bad("system_instructions too long");
    }
    let mut cfg = PackerConfig::default();
    if let Some(w) = req.word_budget {
        if !(16..=4096).contains(&w) {
            return bad("word_budget out of range");
        }
        cfg.working_memory_word_budget = w;
    }
    if let Some(t) = req.token_budget {
        if !(64..=8192).contains(&t) {
            return bad("token_budget out of range");
        }
        cfg.working_memory_token_budget = t;
    }
    if let Some(k) = req.top_k_tools {
        if !(1..=32).contains(&k) {
            return bad("top_k_tools out of range");
        }
        cfg.top_k_tools = k;
    }
    if let Some(sys) = req.system_instructions.clone() {
        cfg.system_instructions = sys;
    }
    let word_budget = cfg.working_memory_word_budget;
    let token_budget = cfg.working_memory_token_budget;
    let mut packer = ContextPacker::new(cfg);
    for (i, t) in req.turns.iter().enumerate() {
        packer.push_message(format!("turn_{i}"), &t.role, &t.content, None);
    }
    let packed = packer.pack_prompt(&req.session_id, &req.query, &state.store)?;
    let est = nexus_airlock::estimate_tokens;
    let parts = [
        packed.system_instructions.clone(),
        packed.goal_and_constraints.clone(),
        packed.stable_task_graph_slice.clone(),
        packed.episodic_concepts.clone(),
        packed.available_tool_engrams.clone(),
        packed.dynamic_working_memory.clone(),
    ];
    let t: Vec<usize> = parts.iter().map(|s| est(s)).collect();
    let tokens = TokenBreakdown {
        system_instructions: t[0],
        goal_and_constraints: t[1],
        stable_task_graph_slice: t[2],
        episodic_concepts: t[3],
        available_tool_engrams: t[4],
        dynamic_working_memory: packed.working_memory_tokens,
        total: est(&packed.full_prompt),
        working_memory_word_budget: word_budget,
        working_memory_token_budget: token_budget,
        working_memory_words: packed.working_memory_words,
    };
    Ok(Json(ContextPackResponse {
        sections: parts,
        full_prompt: packed.full_prompt,
        prefix_hash: packed.prefix_hash,
        tool_card_ids: packer.mounted_tool_ids().iter().cloned().collect(),
        mounted_tool_schemas: packed.mounted_tool_schemas.len(),
        kept_turns: packer.working_memory().len(),
        tokens,
    }))
}
