// =============================================================================
// File: crates/nexus-mesh/src/telemetry.rs
// Purpose: live telemetry hook for the private knowledge mesh (fourth mode Domain VI profile
//          rows CAP-1209..1216, "real-time desktop UI & CLI telemetry stream"). Mesh operations
//          call [`emit`]; nothing happens until a host installs a sink with [`set_sink`]. The
//          NEXUS runtime installs one that forwards to its shared telemetry bus
//          (`nexus_runtime::telemetry_bus`, SSE route `/v1/nexus/telemetry/stream`, 60 Hz
//          coalescing, management token), so this crate does not depend on the runtime.
// Topics:  mesh.noise (handshake done, wire bytes), mesh.acl (namespace decision 1/0),
//          mesh.sync (bundle items accepted of total), mesh.skill (capsule bytes),
//          mesh.scrub (redactions), mesh.quarantine (capsule mounted 1/0), mesh.diloco (outer
//          delta bytes of params), mesh.tombstone (items removed).
// Security: events carry counts and short public ids only (peer key prefixes, namespace
//          names, capsule id prefixes): never plaintext, keys or claim text (CWE-532, NIST
//          AU-9). The sink is set once (OnceLock) so a later caller cannot redirect events.
// Dependencies: std only.
// =============================================================================

use std::sync::OnceLock;

/// Kind of metric (mirrors the runtime bus kinds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Work done / amount.
    Progress,
    /// Share of something covered.
    Coverage,
    /// A decision or uncertainty signal.
    Epistemic,
}

/// A telemetry sink: (topic, id, kind, value, total, done).
pub type Sink = fn(&str, &str, Kind, f64, Option<f64>, bool);

static SINK: OnceLock<Sink> = OnceLock::new();

/// Installs the process-wide sink. Returns false if one was already installed (first wins).
pub fn set_sink(sink: Sink) -> bool {
    SINK.set(sink).is_ok()
}

/// True when a sink is installed.
pub fn enabled() -> bool {
    SINK.get().is_some()
}

/// Emits one metric to the installed sink (no-op without one).
pub fn emit(topic: &str, id: &str, kind: Kind, value: f64, total: Option<f64>, done: bool) {
    if let Some(s) = SINK.get() {
        s(topic, &short(id), kind, value, total, done);
    }
}

/// Lower-cased, `[a-z0-9_.:-]`, at most 16 chars: a public prefix, never a full secret.
fn short(id: &str) -> String {
    let v: String = id
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | ':' | '-')
        })
        .take(16)
        .collect();
    if v.is_empty() {
        "x".into()
    } else {
        v
    }
}
