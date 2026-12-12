// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/pinning.rs
// Purpose: Canonical SHA-256 tool schema pinning and rug-pull drift blocking
//          (CAP-284). The operator approves a tool once; its fingerprint (SHA-256 of
//          the key-sorted JSON of name, description and input schema) is pinned. If
//          the server later changes the description or schema, calls fail closed until
//          the operator pins again. Key order and whitespace do not change the print.
// Inputs:  `ToolSpec`s as currently published by servers (untrusted).
// Outputs: fingerprints and allow/refuse verdicts.
// Security controls:
//   - CWE-345 / NIST SI-7: content fingerprint with SHA-256 (FIPS 180-4).
//   - OWASP LLM01 / MCP "rug pull": a changed description cannot slip new instructions
//     into the prompt; unpinned tools are refused (deny by default, NIST AC-3).
//   - CWE-400: at most MAX_PINS entries.
// Dependencies: sha2 (via super::sha256_hex), crate::cache canonical JSON.
// =============================================================================

use super::catalog::ToolSpec;
use super::{sha256_hex, McpNxError, Result};
use crate::cache::canonicalize_json_value;
use serde_json::json;
use std::collections::BTreeMap;

/// Most pins in one store.
pub const MAX_PINS: usize = 8_192;

/// Canonical fingerprint of what the model sees about a tool.
pub fn fingerprint(spec: &ToolSpec) -> String {
    let v = json!({"name": spec.name, "description": spec.description, "inputSchema": spec.input_schema});
    sha256_hex(canonicalize_json_value(&v).to_string().as_bytes())
}

/// Operator-approved fingerprints by tool id.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PinStore {
    pins: BTreeMap<String, String>,
}

impl PinStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Operator approval: pins the spec's current fingerprint (also used to re-pin after
    /// reviewing a change). Returns the fingerprint.
    pub fn pin(&mut self, spec: &ToolSpec) -> Result<String> {
        let id = spec.id();
        if !self.pins.contains_key(&id) && self.pins.len() >= MAX_PINS {
            return Err(McpNxError::Limit("pin count".into()));
        }
        let fp = fingerprint(spec);
        self.pins.insert(id, fp.clone());
        Ok(fp)
    }

    /// Removes a pin.
    pub fn unpin(&mut self, id: &str) -> bool {
        self.pins.remove(id).is_some()
    }

    /// Pinned fingerprint, if any.
    pub fn get(&self, id: &str) -> Option<&str> {
        self.pins.get(id).map(String::as_str)
    }

    /// All pins (id -> fingerprint).
    pub fn all(&self) -> &BTreeMap<String, String> {
        &self.pins
    }

    /// Replaces all pins (used when restoring a savepoint).
    pub fn replace_all(&mut self, pins: BTreeMap<String, String>) {
        self.pins = pins;
    }

    /// Allows a call only when the tool is pinned and unchanged.
    ///
    /// # Errors
    /// `Refused` for an unpinned tool; `Integrity` when the published schema or
    /// description drifted from the pin.
    pub fn check(&self, spec: &ToolSpec) -> Result<()> {
        let id = spec.id();
        let pinned = self
            .pins
            .get(&id)
            .ok_or_else(|| McpNxError::Refused(format!("tool {id} is not pinned")))?;
        let ok = *pinned == fingerprint(spec);
        // CAP-1365: pin-check telemetry (1 = match, 0 = drift) per tool.
        super::telemetry::emit(
            "mcp_nx.pins",
            &id,
            super::telemetry::MetricKind::Coverage,
            if ok { 1.0 } else { 0.0 },
            Some(1.0),
            true,
        );
        if !ok {
            return Err(McpNxError::Integrity(format!(
                "tool {id} changed since it was pinned; operator must re-pin"
            )));
        }
        Ok(())
    }
}
