// =============================================================================
// Security references in this file: CWE-117, CWE-532, CWE-20 (cited in the comments below).
//
// File: crates/nexus-proxy/src/mcp_nx/telemetry.rs
// Purpose: Live progress / coverage / epistemic metrics from MCP-NX operations (fourth mode
//          profile rows CAP-1363..1370, "Real-Time Desktop UI & CLI Telemetry Stream").
//          Each MCP-NX topic emits under its own topic name:
//            mcp_nx.transport  frame encode/decode          (bytes)
//            mcp_nx.router     card lists + lazy expansion   (cards shown / schema expanded)
//            mcp_nx.pins       schema pin checks             (1 = match, 0 = drift)
//            mcp_nx.validator  argument validation           (1 = valid, 0 = refused)
//            mcp_nx.pipe       `$ref` resolution             (refs resolved)
//            mcp_nx.wasi       micro-tool runs               (fuel used)
//            mcp_nx.synth      tool synthesis fixtures       (fixtures passed of total)
//            mcp_nx.cards      desktop card frames           (payload bytes)
//          The library does not depend on the runtime: a host installs a sink once
//          (`set_sink`). NEXUS hosts install `nexus_runtime::telemetry_bus::publish`, which
//          coalesces to 60 Hz per (topic, id) and serves `GET /v1/nexus/telemetry/stream`
//          (SSE) to NEXUS Desktop and the CLI. With no sink, `emit` is a cheap no-op.
// Inputs:  numbers and short ids from MCP-NX code (never tool output text).
// Outputs: calls into the installed sink.
// Security controls:
//   - CWE-117 / CWE-532: ids are reduced to [a-z0-9_.:-]{1,64} before they leave; only
//     numbers and fixed topic names are emitted, never arguments, outputs or secrets.
//   - CWE-20: non-finite numbers are dropped.
//   - The sink is a plain fn pointer behind an RwLock (no allocation, no blocking I/O here).
// Dependencies: std only.
// =============================================================================

use std::sync::RwLock;

/// Metric kind (mirrors the runtime bus).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricKind {
    /// Work done so far (`value` of `total`).
    Progress,
    /// Fraction or count of checks that passed.
    Coverage,
    /// An uncertainty / divergence score.
    Epistemic,
}

/// Sink signature: (topic, id, kind, value, total, done) -> delivered.
pub type Sink = fn(&str, &str, MetricKind, f64, Option<f64>, bool) -> bool;

static SINK: RwLock<Option<Sink>> = RwLock::new(None);

/// Topic names (fixed, allow-listed).
pub const TOPICS: [&str; 8] = [
    "mcp_nx.transport",
    "mcp_nx.router",
    "mcp_nx.pins",
    "mcp_nx.validator",
    "mcp_nx.pipe",
    "mcp_nx.wasi",
    "mcp_nx.synth",
    "mcp_nx.cards",
];

/// Installs (or with `None` removes) the process-wide sink.
pub fn set_sink(sink: Option<Sink>) {
    *SINK.write().unwrap_or_else(|p| p.into_inner()) = sink;
}

/// True when a sink is installed.
pub fn enabled() -> bool {
    SINK.read().map(|s| s.is_some()).unwrap_or(false)
}

/// Reduces any id to `[a-z0-9_.:-]{1,64}`.
pub fn clean_id(s: &str) -> String {
    let v: String = s
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | ':' | '-')
        })
        .take(64)
        .collect();
    if v.is_empty() {
        "x".into()
    } else {
        v
    }
}

/// Emits one metric to the sink (no-op without one). `topic` must be one of `TOPICS`.
pub fn emit(topic: &str, id: &str, kind: MetricKind, value: f64, total: Option<f64>, done: bool) {
    let Some(sink) = *SINK.read().unwrap_or_else(|p| p.into_inner()) else {
        return;
    };
    // SECURITY: fixed topics, sanitized ids, finite numbers only (CWE-20, CWE-117).
    if !TOPICS.contains(&topic) || !value.is_finite() || total.is_some_and(|t| !t.is_finite()) {
        return;
    }
    let _ = sink(topic, &clean_id(id), kind, value, total, done);
}
