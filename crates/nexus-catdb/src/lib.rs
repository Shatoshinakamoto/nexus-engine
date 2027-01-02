//! File: crates/nexus-catdb/src/lib.rs
//!
//! Security references in this file: CWE-918, CWE-89, CWE-74, CWE-20, CWE-400, CWE-732, CWE-59, CWE-209 (cited in the comments below).
//!
//! Purpose: `nexus-catdb`, the opt-in **category database** that gives a NEXUS model (a `.dbrt`
//! database-runtime model or any `.nexus` / `.nxm` model) category-directed context:
//!
//! - [`db`]: the SQLite store and executor: category > sub-category tree, per-category token
//!   counts, prompt routing (beam search, multinomial naive Bayes over counts), routed FTS5
//!   context search, exact teach / forget without retraining, the research cache.
//! - [`research`]: link normalisation, so one page has one cache key and is read once.
//! - [`text`]: the tokenizer (allow-listed alphanumeric tokens).
//! - [`lessons`]: experience memory: failures grouped by error shape, fixes, verification, consolidation
//!   (raw errors cleared once learned) (LRN-1).
//! - [`insights`]: routing explanations, time travel over the operation log, read-only SQL views (LRN-11).
//! - [`mcp`]: MCP stdio server with lesson and context tools for agents (LRN-2) and the memory contract (NTI-58).
//! - [`transcripts`]: opt-in read-only import of Claude Code / Codex transcripts, redacted (NTI-84, NTI-46).
//! - [`memory`]: versioned agent memories with rollback (`remember` / `recall` / `rollback` / `search`, NTI-58).
//! - [`dbrt_export`]: compiles the tree into an arena `.dbrt` file (kind `dbrt-from-catdb-v1`, SL-9).
//!
//! It is the native Rust counterpart of the CatDB and dbrt prototypes in arena-nexus-engine
//! (`catdb/`, `dbrt/`, owner's experimental `.dbrt` format): the classifier and passage parts
//! that sit next to the `.dbrt` model container (`DBRT-NX-1`, crates/nexus-ollama/src/dbrt.rs).
//! Design: docs/features/catdb-context.md.
//!
//! Inputs/outputs and trust boundaries: prompts, passages, links and research pages are
//! untrusted text; category paths are allow-listed; the database file is owner-controlled
//! (0600). Nothing in this crate opens a network connection (CWE-918).
//!
//! Security controls (details per module): CWE-89 (bound parameters only), CWE-74 (FTS5 query
//! built from allow-listed tokens), CWE-20 / CWE-400 (allow-lists and caps on every input),
//! CWE-732 / CWE-59 (owner-only file, no links), CWE-209 (fixed error codes), CWE-522 (links with
//! credentials refused), OWASP LLM01 (context labelled as reference data). Following these
//! controls does not by itself make a system compliant with any standard; that needs assessment.
//!
//! Dependencies: rusqlite, serde, serde_json, sha2, hex, clap, ring (workspace pins) and blake2 =0.11.0
//! (already in Cargo.lock for `snow`; used only for the `.dbrt` vocabulary keys).

pub mod archive;
pub mod chunk;
pub mod cnb_tree;
pub mod db;
pub mod dbrt_export;
// NTI-71: office/PDF/e-book documents taught through a converter hook (the isolated nexus-docconv helper).
pub mod docs;
pub mod extents;
pub mod feedback;
pub mod insights;
pub mod lesson_bundle;
pub mod lessons;
pub mod local_http;
pub mod mcp;
// NTI-58: agent memory contract (remember / recall / rollback / search) for Agency agents with memory.
pub mod memory;
pub mod model_summary;
/// NTI-107: notebook view (answers from picked sources with system-attached citations).
pub mod notebook;
pub mod partitions;
// NTI-12: agent roster importer (agency-agents shape) and role routing under `roles/<division>/<slug>`.
pub mod roles;
pub mod skills;
// NTI-48: a learned category (site, documents) exported as an Agent Skills folder.
pub mod research;
pub mod routing;
/// NTI-142: NXDB + CatDB security knowledge pack (Kali tool flags, CWE patterns, language audit rules).
pub mod security_pack;
pub mod skill_export;
pub mod text;
// NTI-84 / NTI-46: opt-in, read-only import of other agents' local transcripts (search + lessons).
pub mod transcripts;
/// Owner-only file ACLs on Windows for the signing key (the Unix side uses mode 0600).
#[cfg(windows)]
mod winacl;

pub use db::{
    parse_category, CatDb, CategoryInfo, Classification, ContextPassage, ContextResult,
    PassageInfo, ResearchLookup, RoutedPath, Stats, TeachOutcome, KIND,
};

/// A catdb failure, as one fixed code (never a value from the input or SQLite's text, CWE-209).
///
/// Codes: `bad_category`, `category_too_deep`, `empty_text`, `text_too_large`, `bad_text`,
/// `bad_label`, `no_tokens`, `not_found`, `too_many_categories`, `too_many_passages`,
/// `corrupt_passage`, `corrupt_tree`, `bad_url`, `url_credentials`, `bad_ttl`, `not_a_file`,
/// `not_catdb`, `bad_name`, `bad_route_weight`, `bad_routing_mode`, `io`, `store`, `encode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatDbError(pub &'static str);

impl std::fmt::Display for CatDbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "catdb: {}", self.0)
    }
}

impl std::error::Error for CatDbError {}

/// Validates a catdb database name (the file is `<name>.catdb` in the catdb folder).
///
/// Security: allow-list `[a-z0-9_-]`, 1..=48 characters, so a name can never be a path (CWE-22).
pub fn validate_db_name(name: &str) -> Result<&str, CatDbError> {
    if name.is_empty()
        || name.len() > 48
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(CatDbError("bad_name"));
    }
    Ok(name)
}
