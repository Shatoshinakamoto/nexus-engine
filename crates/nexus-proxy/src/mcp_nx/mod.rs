// =============================================================================
// Security references in this file: CWE-20, OWASP ASVS V5, CWE-400, CWE-770, CWE-74, OWASP LLM01, CWE-345, NIST SI-7 (cited in the comments below).
//
// File: crates/nexus-proxy/src/mcp_nx/mod.rs
// Purpose: MCP-NX, the fourth-mode MCP tool layer (Domain VIII of the fourth-mode
//          encyclopedia, docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md,
//          CAP-281..CAP-320 and the Domain VIII profile rows CAP-1323..CAP-1399).
//          It is a library of opt-in building blocks that sit between a model's tool
//          calls and MCP servers:
//            frame       `nexus-binary-v1` binary frames + capability negotiation
//            pipe        content-addressed `art_<hash12>` artifacts, `$ref` pipes
//                        between tools, data-plane taint guard, quarantine wrapping
//            catalog     polymorphic tool adapters, `server:tool` namespacing,
//                        two-phase lazy schema expansion, allow-list, paginated
//                        discovery with atomic commit
//            pinning     canonical SHA-256 schema pins and rug-pull drift blocking
//            governor    per-tool token buckets, circuit breaker, stdio supervisor
//            guardrail   run-level deny-by-default policy (scope + argv + budget +
//                        per-target noise + approval) with a hash-chained audit trail
//            macros      recorded tool workflows replayed through the gate  (CAP-320)
//            units       `x-nexus-unit` dimensional checks on tool arguments
//            schema_infer output-schema inference, versioning, jsonpath key checks
//            elicit      ask-instead-of-guess gate for ambiguous write arguments
//            saga        compensating rollback, atomic batches, dry-run overlay
//            proc        sanitized child env, process-group kill, streaming output
//            sse         pre-parser SSE byte cap and pending-POST limiter
//            admission   zero-trust HTTP admission checks
//            audit       JSON-pointer redaction, cost ledger, record/replay, diffs
//            approval    side-effect classification and signed approval requests
//            gate        deterministic pre-execution gate over all of the above
//            receipts    Ed25519-signed provenance receipts (ring)
//            savepoint   checksummed state savepoints for crash recovery
//            browser     ephemeral-profile browser DOM broker + egress proxy (CAP-306)
//            failure_gate repeat-failure blocker with corrective hints   (CAP-291)
//            prefetch    speculative readonly prefetch from intent signals (CAP-295)
//            competence  tool-competence map + .nxskill adapter mounting  (CAP-310)
//            resource_sync MCP resource/prompt change sync + task wakes   (CAP-313)
//            job_windows Windows Job Object process-tree kill            (CAP-314)
//            validator_store transactional schema set of the validator (CAP-1358)
//            wasi_tool   in-process WASI micro-tools + tool synthesis   (CAP-296/297)
//            cards       server side of the desktop tool cards (card frames)  (CAP-292)
//            telemetry   live metrics from every topic to a host sink   (CAP-1363..1370)
//          Nothing here is wired into the default request path: the existing
//          executor, cache, verifier and routes behave exactly as before. Callers
//          (tests, opt-in routes, future gateway wiring) use these types directly.
// Inputs:  tool specs, tool arguments and tool outputs, all treated as untrusted.
// Outputs: verdicts, transformed arguments, signed receipts, audit records.
// Security controls (details in each file):
//   - CWE-20 / OWASP ASVS V5: allow-list validation of every identifier and argument.
//   - CWE-400 / CWE-770: every map, buffer, frame and loop has a hard cap.
//   - CWE-74 / OWASP LLM01: untrusted tool output is quarantined and tainted.
//   - CWE-345 / NIST SI-7: SHA-256 content addressing, schema pins, signed receipts.
//   - CWE-532 / NIST AU-9: secrets are redacted from audit copies.
//   - NIST AC-3 / AC-6: deny-by-default allow-lists and approval gates.
// Dependencies: serde_json, sha2, hex, regex, ring (Ed25519 + HMAC, already in the
//               workspace), rusqlite (already in the workspace), nexus-store.
// =============================================================================

pub mod admission;
pub mod approval;
pub mod audit;
pub mod browser;
pub mod browser_agent;
// NTI-77: route memory for the browser agent in the EMB-1 screen atlas (replays known steps without a model call).
pub mod browser_memory;
// NTI-156: what the opened pages of one browser run said (lists over several pages, the last question of a run).
pub mod browser_notes;
// NTI-110: browser runs that an agent asked for; they wait here until the person starts them in NEXUS Desktop.
pub mod browser_requests;
// NTI-134: read-only site scout for the browser agent (finds pages behind menus before the first model call).
pub mod browser_scout;
pub mod cards;
pub mod catalog;
pub mod competence;
/// NTI-143: native Rust Decepticon-parity orchestrator (on-demand specialist workloads + structured operation-plan -> recon -> approval-gated active validation -> report).
pub mod decepticon;
pub mod elicit;
/// Clean-room, guardrail-bound authorized-engagement orchestrator (plan -> intent ->
/// gated worker -> findings). Human approval required for every active/offensive step;
/// NEXUS ships only a dry-run executor. Opt-in; never on the default request path.
pub mod engagement;
/// Opt-in per-call approval + destructive refusal for POST /nexus/tools/execute and for every workflow step
/// (NEXUS_MCP_NX_EXEC=1), HX-17.
pub mod exec_gate;
pub mod failure_gate;
pub mod frame;
pub mod gate;
pub mod governor;
/// Run-level agent guardrail ("autonomy with brakes"): composes scope/argv/budget/
/// noise/approval into one deny-by-default policy with a hash-chained audit trail.
/// Opt-in; constructed by callers, never on the default request path.
pub mod guardrail;
#[cfg(windows)]
pub mod job_windows;
pub mod loop_engine;
pub mod macros;
pub mod pinning;
pub mod pipe;
pub mod prefetch;
pub mod proc;
pub mod receipts;
pub mod resource_sync;
pub mod rustyfiles;
pub mod saga;
pub mod savepoint;
pub mod schema_infer;
pub mod sse;
pub mod telemetry;
/// Opt-in binding of the guardrail to the tool-execute path (ARX-6, NEXUS_GUARDRAIL=1):
/// per-session usage budgets + a hash-chained audit of tool calls. Off by default.
pub mod tool_gate;
pub mod units;
pub mod validator_store;
pub mod wasi_tool;

use sha2::{Digest, Sha256};

/// Errors from the MCP-NX layer.
///
/// # Security
/// Messages are short and fixed in shape: they name the rule that refused the call and,
/// at most, a validated identifier. They never echo argument values, which may hold
/// secrets (CWE-209, CWE-532).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum McpNxError {
    /// Malformed input (bad identifier, bad frame, bad reference syntax).
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A policy refused the call (allow-list, taint guard, approval, pin drift).
    #[error("refused: {0}")]
    Refused(String),
    /// A hard resource cap was hit (CWE-400).
    #[error("limit exceeded: {0}")]
    Limit(String),
    /// The named thing does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// An integrity check failed (digest, signature, checksum).
    #[error("integrity check failed: {0}")]
    Integrity(String),
    /// An I/O or process operation failed.
    #[error("io error: {0}")]
    Io(String),
}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, McpNxError>;

/// Lower-case hex SHA-256 of `bytes` (FIPS 180-4).
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Rough token estimate used for budget comparisons: one token per four bytes, rounded up.
///
/// This is the usual rule of thumb for English and JSON with BPE tokenizers; the tests only
/// compare ratios between two texts measured the same way, never absolute counts.
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// Checks an identifier (server id, tool name) against a strict allow-list:
/// 1..=64 bytes of `[A-Za-z0-9_.-]`, not starting with `.` or `-`.
///
/// # Security
/// Identifiers end up in log lines, map keys and namespaced ids such as `github:search`; a
/// strict alphabet keeps `:`/`/`/control characters out (CWE-20, CWE-117 log injection).
pub fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// Constant-time equality for secrets of possibly different length (CWE-208).
///
/// The loop always walks the longer input so the time depends on lengths only, never on
/// where the first differing byte is.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let n = a.len().max(b.len());
    let mut diff: u8 = (a.len() != b.len()) as u8;
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}
