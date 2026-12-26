// =============================================================================
// File: crates/nexus-proxy/src/routes/mod.rs
// Purpose: Route handler module exports (Track 1 - Feature F-04).
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection)
// =============================================================================

pub mod airlock;
/// Opt-in arm's-length ARTEX adapter routes under /v1/nexus/artex (NEXUS_ARTEX=1).
pub mod artex;
pub mod authors;
/// Opt-in browser runs that an agent asks for and the person starts, /v1/nexus/browser-agent (NEXUS_BROWSER_AGENT=1).
pub mod browser_agent;
pub mod chat;
pub mod context_pack;
/// SQLite-NX database routes under /v1/nexus/db (opt-in, NEXUS_SQLITE_NX=1).
pub mod db;
/// Opt-in native Rust Decepticon-parity security console routes under /v1/nexus/decepticon (NEXUS_DECEPTICON=1).
pub mod decepticon;
pub mod embed;
pub mod health;
pub mod inject;
/// Opt-in Loop Engineering / Ralph-Loop routes under /v1/nexus/loop (NEXUS_LOOP_ENGINE=1).
pub mod loop_engine;
/// Opt-in read-only MCP-NX tool listing GET /v1/nexus/mcp/tools (NEXUS_MCP_NX=1).
pub mod mcp_nx;
pub mod mcp_nx_grid;
pub mod offline;
/// Opt-in RustyFiles MCP policy & exec routes under /v1/nexus/rustyfiles (NEXUS_RUSTYFILES=1).
pub mod rustyfiles;
pub mod state;
pub mod swarm;
pub mod tags;
pub mod tools;
pub mod workflows;

pub use airlock::{airlock_ingest_handler, airlock_query_handler, artifacts_list_handler};
pub use chat::{
    api_chat_handler, api_generate_handler, openai_chat_completions_handler, packer_preview_handler,
};
pub use embed::embed_handler;
pub use health::health_handler;
pub use offline::{offline_get_handler, offline_post_handler};
pub use state::{
    config_get_handler, config_post_handler, config_reset_handler, failures_clear_handler,
    failures_list_handler, memories_delete_handler, memories_list_handler, memories_upsert_handler,
    state_details_handler, state_graph_handler, state_prune_handler, state_summary_handler,
};
pub use tags::{api_ps_handler, api_show_handler, openai_models_handler, tags_handler};
pub use tools::{tools_execute_handler, tools_list_handler, tools_route_handler};
pub use workflows::workflows_execute_handler;
