//! File: claude-rust/core/src/lib.rs
//!
//! Purpose: claude-rust-core, the library behind the Rust (Tauri 2) variant of the redesigned NEXUS Desktop app
//! (plan: docs/architecture/claude-desktop-redesign-plan.md; feature page: docs/features/claude-desktop.md).
//! The Tauri crate in ../src-tauri only draws the window, forwards the one `bridge_call` command to
//! [`bridge::Bridge`] and shows native dialogs; every decision is made here, where it can be tested without a
//! display.
//!
//! Modules, in two groups:
//!  - Shared rules, ported one-to-one from the TypeScript the Electron variant uses (claude-ui `src/shared/*` and
//!    claude-electron `src/main/*`), with a parity test against Node.js output: `js`, `canonical`, `audit`,
//!    `redact`, `errors`, `limits`, `methods`, `links`, `csp`, `config`, `config_diff`, `endpoints`, `stream`,
//!    `catalog`, `launch`, `describe`, `netenv`, `setup` and `studio_import` (the first-run wizard's rules).
//!  - The running app: files and folders (`fsutil`, `paths`), stores (`audit_log`, `config_store`, `secrets`,
//!    `vault`, `service_logs`), consent (`approvals`), loopback HTTP (`http`), chat streaming (`chat`), models
//!    and catalog (`models`, `catalog_search`), processes (`spawn`, `supervisor`), `diagnostics`, the method
//!    dispatcher (`bridge`), the first-run wizard's file, program and Ollama checks (`setup_host`), the app
//!    wiring (`app`) and the window's navigation and download rules (`window_rules`).
//!
//! Inputs: bridge calls from the window (untrusted), settings and data files (owner-only), service replies.
//! Outputs: bridge replies and events, files in the data folder, service processes.
//! Security: the controls of each module are listed in its own header; the overall model (deny-by-default
//! method list, native consent for sensitive actions, loopback-only services, owner-only data folder, OS
//! key store for secrets) is described in docs/features/claude-desktop.md.
//! Dependencies: see ../Cargo.toml.

#![forbid(unsafe_op_in_unsafe_fn)]

// Shared rules (parity-tested against the TypeScript code).
pub mod audit;
pub mod canonical;
pub mod catalog;
pub mod config;
pub mod config_diff;
pub mod csp;
pub mod describe;
pub mod describe_direct_load;
pub mod describe_share;
pub mod endpoints;
pub mod errors;
pub mod foreground_yield;
pub mod js;
pub mod launch;
pub mod loaded_models;
pub mod limits;
pub mod links;
// The one client for servers on this computer (same source as nexus_tls::local).
pub mod local_http;
pub mod methods;
pub mod netenv;
pub mod p2p_join;
pub mod redact;
pub mod settings_bundle;
pub mod settings_cm;
pub mod settings_lan;
pub mod settings_pack;
pub mod settings_plan;
pub mod settings_share;
pub mod setup;
pub mod stream;
pub mod studio_import;

// The running app.
// A2A-2: opt-in Agent2Agent 1.0 client behind `nexus a2a`.
pub mod a2a_client;
pub mod app;
pub mod approvals;
pub mod audit_log;
pub mod bridge;
pub mod catalog_search;
pub mod chat;
pub mod config_store;
pub mod connections;
pub mod crypto;
// Develop tab board (owner 2026-12-05, plan DEV-1..DEV-9); remove this line to drop the feature.
// FQK-13: made-up secrets and harmless sentences for the tests of the stores and exports.
#[cfg(test)]
pub(crate) mod canaries;
pub mod automations;
pub mod needs_you; // SHP-19: what waits for the person, what runs, what is done
pub mod automations_cli;
pub mod ui_mods; // SHP-21: mods of the window that are data only
pub mod command_catalog;
pub mod coord;
pub mod coord_runner;
pub mod credit_match;
pub mod develop;
/// SHP-13: event file with cursors over the Develop stores (nobody polls).
pub mod event_log;
// NTI-82: Develop board "Converge" (compare the attached folder with acceptance lines, add what is left).
pub mod agent_auto;
pub mod agent_cli;
// OMS-E6: checkers for structured files (`.nxs`, JSON, YAML, sweep settings): the agent's DONE gate and `nexus check`.
pub mod checkers;
pub mod agent_media;
pub mod agent_media_tools;
pub mod agent_stream;
pub mod agent_tools;
pub mod develop_channel;
pub mod develop_converge;
pub mod develop_import;
pub mod work_loop;
/// SHP-14: one budget (turns, tokens, model time) for a run and everything it starts.
pub mod task_budget;
// SHP-1: path locks between cooperating agents, and their terminal and MCP face.
pub mod guards_cli;
pub mod path_locks;
// NTI-40: fast-anything bridge for the `nexus` CLI (`nexus fast`, task "-" on stdin); remove to drop it.
pub mod agent_fast;
// NTI-41: pure helpers of the Develop "Speed up this project" card (fast-anything argument vectors, port digests).
pub mod fast_kit;
// NTI-112: external CLI worker kind (presets, scratch folder, counting relay).
pub mod cli_worker;
// NTI-5: `nexus pack` (a folder packed into one model-ready file, secrets kept out); remove to drop it.
pub mod pack;
// NTI-108: `nexus explain` (explain outline of a diff: checked / reached / assumed / unexplained); remove to drop it.
pub mod explain_diff;
/// SHP-24: one hardened way to run git, and the local merge queue on top of it.
pub mod git_run;
pub mod merge_queue;
pub mod merge_queue_cli;
/// SHP-2, SHP-3, SHP-4: checkpoints of a checkout as hidden git refs, a checkout for each agent, who plans to change what,
/// and their commands.
pub mod agent_worktrees;
pub mod checkpoints;
pub mod overlap;
pub mod rewind_fork;
pub mod trees_cli;
/// SHP-5: repository notes, Markdown files that every worktree of a repository shares.
pub mod repo_notes;
/// SHP-25: the day's coordinator notes as memory proposals that the person accepts one by one.
pub mod dream;
/// SHP-16: a redacted, searchable index of agent sessions on this computer.
pub mod traces;
/// SHP-10: the Quality hub for outside programs, and findings of outside reviewers that wait for the person.
pub mod review_service;
/// SHP-6: notes on diff lines, sent to an agent as one prompt.
pub mod review_notes;
/// SHP-5, SHP-6: `nexus memory` and `nexus notes`.
pub mod mind_cli;
// NTI-108: opt-in mutation check of an explain outline ("prove the marks").
pub mod explain_prove;
pub mod explain_summary;
// NTI-81: risk tiers for model-requested commands (Bypass never covers deleting/publishing commands).
pub mod command_risk;
// NTI-95: reads `.git/index` (no git process) so a clean-tree `git checkout .` is not flagged as destructive.
pub mod git_index;
// NTI-23/NTI-51: Lean 4 proof checker (kernel replay, statement match, axiom audit) for `nexus lean` and Cogentic.
pub mod lean_check;
// NTI-52: `nexus --challenge` (hashed frozen spec + several independent checkers, all must pass).
pub mod challenge;
// NTI-64: run one chat code block in the `nexus` sandbox after a yes (`nexus run-code`).
pub mod code_runner;
// NTI-63: scheduled agent tasks (`nexus schedule`), same approvals and budgets as a manual run.
pub mod schedule;
// NTI-20: token/cost ledger view over saved CLI sessions (`nexus usage`).
pub mod audit_kit;
pub mod collections;
pub mod diagnostics;
pub mod discover_filters;
pub mod docs_cli;
pub mod docs_kit;
pub mod forge;
pub mod fsutil;
pub mod gguf_head;
pub mod github;
// FQK-6: the open hand-off folder (nexus-handoff/v1) of a Develop project.
pub mod handoff;
pub mod http;
pub mod hub;
pub mod hub_downloads;
pub mod hub_shelf;
// FQK-3/4/43: "Choose your IDE": the stored choice, the checked start of our own IDE, the external IDE contract.
pub mod external_ide;
pub mod ide_choice;
pub mod ide_program;
pub mod keystore;
pub mod mcp_client;
pub mod mcp_link;
pub mod mcp_oauth;
pub mod mcp_stdio;
pub mod model_get;
pub mod model_import;
pub mod model_intake;
pub mod model_prefs;
pub mod model_resolve;
pub mod model_sources;
pub mod model_yaml;
pub mod models;
pub mod paths;
pub mod plan_files;
pub mod usage_limit; // SHP-15: a provider's typed usage limit: switch and share the context, or stay
pub mod turn_journal; // SHP-11: what was sent and what came back, for the time after a crash
pub mod rail; // SHP-8: `nexus rail`, a test command with its results beside it
pub mod rng;
pub mod roster;
pub mod runbook;
pub mod secrets;
pub mod service_logs;
pub mod setup_host;
/// CSH-11: `nexus share` (community packages from the main CLI).
pub mod share_cli;
pub mod teleport_cli; // SHP-18: `nexus teleport`, the node program's workspace teleport
/// CSH-31, 50, 51, 54, 55, 57: `nexus share trust`, `works`, `keep`, `report` and their relatives.
pub mod share_people_cli;
/// CSH-47: the two texts of `nexus share updates` and `nexus share changes`.
pub mod share_updates;
pub mod source_civitai;
pub mod source_docker;
pub mod source_kaggle;
pub mod source_modelscope;
pub mod source_ollama;
pub mod source_openrouter;
pub mod spawn;
pub mod supervisor;
pub mod sysstats;
pub mod ui_draft;
pub mod updates;
pub mod usage;
pub mod vault;
pub mod voice;
pub mod web;
pub mod win_sandbox;
/// Owner-only file ACLs for private CLI state on Windows (NTI-PC-63).
#[cfg(windows)]
pub mod winacl;
pub mod window_rules;
pub mod workspace;

/// The Git commit this program was built from (its first 12 characters), or `unknown` when it was built without Git.
/// Shown behind the version, so that a test on a computer can be matched to a commit.
pub const BUILD_ID: &str = env!("NEXUS_BUILD_ID");
