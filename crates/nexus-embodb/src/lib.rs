//! File: crates/nexus-embodb/src/lib.rs
//!
//! Security references: each module header lists its controls (CWE-22 confined roots, CWE-89 bound SQL, CWE-345 hash-chained logs).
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
//!
//! - [`irreversible`] (ENW-12): the check for steps that send, pay, publish or delete; such a step from another machine
//!   is neither planned nor run here, and own ones are not shared.
//! - [`episodes`] (EMB-6, EMB-8): surprising visual keyframes (64-bit hashes) and labelled sound fingerprints.
//! - [`competence`] (EMB-10): measured competence per app/skill/tool with "ask the person" advice.
//! - [`trails`] (EMB-11): Memex-style associative links and named trails across everything touched.
//! - [`mcp`] (EMB-4): one MCP server (JSON-RPC 2.0 over stdio) across all configured faculties, read-only by default.
//! - Part 2 faculties (EMB-18..34): [`saga`], [`prospective`], [`affordance`], [`rehearsal`], [`preferences`],
//!   [`receipts`], [`effector`], [`doctwin`], [`demo_capture`], [`world_atlas`], [`vocal_gestures`],
//!   [`body_schema`], [`waits`], [`curiosity`], [`done_criteria`], [`turn_taking`], [`explain`].
//!
//! Trust boundaries: every argument may come from a model (untrusted). Nothing in this crate
//! executes actions on a computer, runs code or opens network connections.
//!
//! Security controls: see each module; shared ones live in [`store`] (0600 files, no symlinks,
//! `trusted_schema=OFF`).
//!
//! Dependencies: rusqlite, serde, serde_json, sha2, hex, getrandom (all workspace pins).
// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]

pub mod affordance;
pub mod atlas;
pub mod body_schema;
pub mod codegraph;
pub mod competence;
pub mod curiosity;
pub mod demo_capture;
pub mod doctwin;
pub mod done_criteria;
pub mod effector;
pub mod episodes;
pub mod explain;
pub mod federation;
pub mod irreversible;
pub mod ledger;
pub mod mcp;
pub mod pack;
pub mod pack_v2;
pub mod preferences;
pub mod prospective;
pub mod receipts;
pub mod rehearsal;
pub mod saga;
pub mod saga_fs;
pub mod skills;
pub mod store;
pub mod trails;
pub mod turn_taking;
pub mod vault;
pub mod vocal_gestures;
pub mod voice;
pub mod waits;
/// Owner-only file ACLs on Windows (the Unix side uses mode 0600).
#[cfg(windows)]
mod winacl;
pub mod world_atlas;

pub use store::EmbError;
