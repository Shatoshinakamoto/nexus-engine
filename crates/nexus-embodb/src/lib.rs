//! File: crates/nexus-embodb/src/lib.rs
//!
//! Purpose: `nexus-embodb`, opt-in databases shaped like the faculties an embodied agent needs
//! (plan: docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md; feature page: docs/features/embodied-databases.md):
//!
//! - [`atlas`] (EMB-1): a screen atlas. Screens of an app become remembered states (structure hash or
//!   64-bit picture hash), actions become edges with measured reliability, and routes are planned
//!   before acting.
//! - [`ledger`] (EMB-2): a task ledger. A plan tree with dependencies, leases, crash recovery,
//!   retries and a hash-chained event log, so long work resumes exactly where it stopped.
//! - [`codegraph`] (EMB-3): a code graph workspace. Symbols are indexed, read and replaced by name
//!   with a SHA-256 precondition, atomic writes and undo, inside a confined root.
//! - [`skills`] (EMB-5): proven atlas routes compiled into one-call skills with per-step screen checks.
//! - [`voice`] (EMB-7): singing score format `.nxvox` (timeline, pitch contour, guide tone) and a consent-signed
//!   voice bank that stores pitch statistics, never audio.
//! - [`episodes`] (EMB-6, EMB-8): surprising visual keyframes (64-bit hashes) and labelled sound fingerprints.
//! - [`competence`] (EMB-10): measured competence per app/skill/tool with "ask the person" advice.
//! - [`trails`] (EMB-11): Memex-style associative links and named trails across everything touched.
//! - [`mcp`] (EMB-4): one MCP server (JSON-RPC 2.0 over stdio) over all three, read-only by default.
//!
//! Trust boundaries: every argument may come from a model (untrusted). Nothing in this crate
//! executes actions on a computer, runs code or opens network connections.
//!
//! Security controls: see each module; shared ones live in [`store`] (0600 files, no symlinks,
//! `trusted_schema=OFF`).
//!
//! Dependencies: rusqlite, serde, serde_json, sha2, hex, getrandom (all workspace pins).

pub mod atlas;
pub mod codegraph;
pub mod competence;
pub mod episodes;
pub mod ledger;
pub mod mcp;
pub mod pack;
pub mod skills;
pub mod store;
pub mod trails;
pub mod vault;
pub mod voice;
/// Owner-only file ACLs on Windows (the Unix side uses mode 0600).
#[cfg(windows)]
mod winacl;

pub use store::EmbError;
