// =============================================================================
// File: crates/nexus-runtime/src/dynamic_pack_loader.rs
// Purpose: Dynamic user-extensible domain starter pack validator and loader
//          (`U42`, Dynamic-vs-Static Philosophy): lets users and teams define
//          custom starter packs (e.g., Robotics, KiCad/PCB, DAW plugins) in
//          bounded JSON files and validate/merge them alongside the 10 built-in
//          declarative packs without recompiling.
// Inputs / trust boundaries: JSON text and filesystem paths are UNTRUSTED input
//          validated fail-closed before merging.
// Security controls:
//   - CCR-2 (deny-by-default): every custom pack MUST set `default_enabled: false`
//     and `silent_download_allowed: false`; violations are rejected.
//   - CWE-20 (input validation): `deny_unknown_fields`, ASCII kebab-case pack IDs,
//     non-empty titles/roles, and MCP ID allow-list checked against
//     `default_native_mcp_catalog()`.
//   - CWE-59 (symlink refusal): file loader checks `symlink_metadata` and opens
//     only bounded regular files.
//   - CWE-400 (resource bounds): `MAX_CUSTOM_PACK_BYTES = 262_144`,
//     `MAX_CUSTOM_PACKS = 64`.
//   - NIST SP 800-53 CM-7 / SI-10; OWASP ASVS L2 V4.1 / V5.1.
// Dependencies: `crate::domain_packs`, `crate::native_mcp_registry`, `serde`,
//               `serde_json`, `thiserror`.
// =============================================================================

//! Dynamic user-extensible domain starter pack validator and bounded loader (`U42`).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain_packs::{default_domain_packs, HardwareProfile};
use crate::native_mcp_registry::default_native_mcp_catalog;

/// Maximum raw JSON size accepted for custom dynamic pack files (`256 KiB`, `CWE-400`).
pub const MAX_CUSTOM_PACK_BYTES: usize = 262_144;
/// Maximum custom packs permitted in one manifest (`CWE-400`).
pub const MAX_CUSTOM_PACKS: usize = 64;
/// Required manifest schema identifier.
pub const CUSTOM_PACK_SCHEMA: &str = "nexus.custom-domain-packs.v1";

/// Errors returned by dynamic custom pack validation or loading.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DynamicPackError {
    #[error("custom pack JSON exceeds {MAX_CUSTOM_PACK_BYTES} bytes")]
    PayloadTooLarge,
    #[error("custom pack manifest schema must be {CUSTOM_PACK_SCHEMA}")]
    InvalidSchema,
    #[error("custom pack count must be 1..={MAX_CUSTOM_PACKS}")]
    InvalidCount,
    #[error("invalid pack id: {0}")]
    InvalidId(String),
    #[error("duplicate or reserved pack id: {0}")]
    DuplicateId(String),
    #[error("pack {0} has an empty title or exceeds 128 bytes")]
    InvalidTitle(String),
    #[error("pack {0} violates deny-by-default (default_enabled and silent_download_allowed must be false)")]
    PolicyViolation(String),
    #[error("pack {pack_id} references unknown MCP id {mcp_id}")]
    UnknownMcpId { pack_id: String, mcp_id: String },
    #[error("pack {0} must declare at least one role slot and one hardware profile")]
    EmptyMetadata(String),
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("custom pack file must be a regular non-symlink file")]
    UnsafeFile,
    #[error("I/O error reading custom packs: {0}")]
    Io(String),
}

/// Dynamic custom pack manifest supplied by users or organizations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomPackManifest {
    pub schema: String,
    pub packs: Vec<CustomDomainPack>,
}

/// One user-defined domain starter pack entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomDomainPack {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub default_enabled: bool,
    #[serde(default)]
    pub silent_download_allowed: bool,
    #[serde(default)]
    pub requires_draft_banner: bool,
    pub opt_in_mcp_ids: Vec<String>,
    pub model_role_slots: Vec<String>,
    pub supported_hardware: Vec<HardwareProfile>,
}

fn valid_pack_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (5..=64).contains(&bytes.len())
        && id.starts_with("pack-")
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !id.ends_with('-')
        && !id.contains("--")
}

/// Validates a custom pack JSON string fail-closed against schema, size,
/// deny-by-default policy, built-in ID collisions, and real MCP catalog IDs.
pub fn validate_custom_pack_json(raw: &str) -> Result<CustomPackManifest, DynamicPackError> {
    if raw.len() > MAX_CUSTOM_PACK_BYTES {
        return Err(DynamicPackError::PayloadTooLarge);
    }
    let manifest: CustomPackManifest =
        serde_json::from_str(raw).map_err(|e| DynamicPackError::InvalidJson(e.to_string()))?;
    if manifest.schema != CUSTOM_PACK_SCHEMA {
        return Err(DynamicPackError::InvalidSchema);
    }
    if manifest.packs.is_empty() || manifest.packs.len() > MAX_CUSTOM_PACKS {
        return Err(DynamicPackError::InvalidCount);
    }

    let builtin_ids: BTreeSet<&str> = default_domain_packs().iter().map(|p| p.id).collect();
    let mcp_ids: BTreeSet<&str> = default_native_mcp_catalog().iter().map(|e| e.id).collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();

    for pack in &manifest.packs {
        if !valid_pack_id(&pack.id) {
            return Err(DynamicPackError::InvalidId(pack.id.clone()));
        }
        if builtin_ids.contains(pack.id.as_str()) || !seen.insert(pack.id.as_str()) {
            return Err(DynamicPackError::DuplicateId(pack.id.clone()));
        }
        let title = pack.title.trim();
        if title.is_empty() || title.len() > 128 || title.chars().any(char::is_control) {
            return Err(DynamicPackError::InvalidTitle(pack.id.clone()));
        }
        // SECURITY: deny-by-default and forbid silent downloads for custom packs (CCR-2).
        if pack.default_enabled || pack.silent_download_allowed {
            return Err(DynamicPackError::PolicyViolation(pack.id.clone()));
        }
        if pack.model_role_slots.is_empty() || pack.supported_hardware.is_empty() {
            return Err(DynamicPackError::EmptyMetadata(pack.id.clone()));
        }
        for mcp_id in &pack.opt_in_mcp_ids {
            if !mcp_ids.contains(mcp_id.as_str()) {
                return Err(DynamicPackError::UnknownMcpId {
                    pack_id: pack.id.clone(),
                    mcp_id: mcp_id.clone(),
                });
            }
        }
    }
    Ok(manifest)
}

/// Loads and validates a custom pack manifest from a regular non-symlink file.
pub fn load_custom_packs_from_file(path: &Path) -> Result<CustomPackManifest, DynamicPackError> {
    // SECURITY: reject symlinks and oversize files before reading (CWE-59, CWE-400).
    let meta = std::fs::symlink_metadata(path).map_err(|e| DynamicPackError::Io(e.to_string()))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(DynamicPackError::UnsafeFile);
    }
    let cap = u64::try_from(MAX_CUSTOM_PACK_BYTES).unwrap_or(u64::MAX);
    if meta.len() > cap {
        return Err(DynamicPackError::PayloadTooLarge);
    }
    let file = std::fs::File::open(path).map_err(|e| DynamicPackError::Io(e.to_string()))?;
    let mut buf = String::new();
    file.take(cap.saturating_add(1))
        .read_to_string(&mut buf)
        .map_err(|e| DynamicPackError::Io(e.to_string()))?;
    validate_custom_pack_json(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_json() -> &'static str {
        r#"{
  "schema": "nexus.custom-domain-packs.v1",
  "packs": [
    {
      "id": "pack-robotics-ros2",
      "title": "Robotics & ROS2 Simulation Pack",
      "default_enabled": false,
      "silent_download_allowed": false,
      "requires_draft_banner": true,
      "opt_in_mcp_ids": ["core-fs", "cad-3dcraft-rust"],
      "model_role_slots": ["coder", "vision"],
      "supported_hardware": ["nvidia-cuda", "cpu-low-ram"]
    }
  ]
}"#
    }

    #[test]
    fn validates_dynamic_pack_manifest_and_enforces_policies() {
        let m = validate_custom_pack_json(sample_json()).expect("valid custom pack");
        assert_eq!(m.packs.len(), 1);
        assert_eq!(m.packs[0].id, "pack-robotics-ros2");

        // Reject silent download opt-in.
        let bad_dl = sample_json().replace(
            r#""silent_download_allowed": false"#,
            r#""silent_download_allowed": true"#,
        );
        assert!(matches!(
            validate_custom_pack_json(&bad_dl),
            Err(DynamicPackError::PolicyViolation(_))
        ));

        // Reject collision with built-in pack ID.
        let dup = sample_json().replace("pack-robotics-ros2", "pack-polyglot-dev");
        assert!(matches!(
            validate_custom_pack_json(&dup),
            Err(DynamicPackError::DuplicateId(_))
        ));

        // Reject unknown MCP ID.
        let bad_mcp = sample_json().replace("cad-3dcraft-rust", "nonexistent-mcp");
        assert!(matches!(
            validate_custom_pack_json(&bad_mcp),
            Err(DynamicPackError::UnknownMcpId { .. })
        ));

        // Reject oversize payload.
        let huge = " ".repeat(MAX_CUSTOM_PACK_BYTES + 1);
        assert_eq!(
            validate_custom_pack_json(&huge),
            Err(DynamicPackError::PayloadTooLarge)
        );
    }

    /// Validates detached Ed25519 signature over raw manifest bytes with domain `NEXUS-PACK-MANIFEST-V1\n`.
    #[test]
    fn validates_capability_contracts_and_manifest_signatures() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let ok = CapabilityContract {
            tool_id: "core-fs.read".into(),
            needs: vec!["fs.workspace.ro".into(), "net.none".into()],
            fails: vec!["not_found".into()],
            has_dry_run: true,
            provide_mock: "mock-fs-ro".into(),
        };
        assert!(validate_capability_contract(&ok).is_ok());

        let bad_wild = CapabilityContract {
            needs: vec!["fs.*".into()],
            ..ok.clone()
        };
        assert!(validate_capability_contract(&bad_wild).is_err());

        let conflict = CapabilityContract {
            needs: vec!["net.none".into(), "net.loopback".into()],
            ..ok
        };
        assert!(validate_capability_contract(&conflict).is_err());

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let raw = sample_json().as_bytes();
        let mut msg = Vec::from(PACK_SIGNATURE_DOMAIN.as_bytes());
        msg.extend_from_slice(raw);
        let sig_hex = hex::encode(kp.sign(&msg).as_ref());
        let pk_hex = hex::encode(kp.public_key().as_ref());
        assert!(verify_manifest_signature(raw, &pk_hex, &sig_hex).is_ok());
        assert!(verify_manifest_signature(b"tampered", &pk_hex, &sig_hex).is_err());
    }
}

/// Domain prefix separating pack manifest signatures from other signing contexts.
pub const PACK_SIGNATURE_DOMAIN: &str = "NEXUS-PACK-MANIFEST-V1\n";
/// Maximum entries in `needs` or `fails` capability lists.
pub const MAX_CONTRACT_ENTRIES: usize = 32;

const ALLOWED_NEEDS_CAPS: &[&str] = &[
    "fs.workspace.ro",
    "fs.workspace.rw",
    "net.none",
    "net.loopback",
    "net.egress.ask",
    "proc.sandbox",
    "gpu.compute",
    "clock.waitboard",
    "bench.readonly",
];

/// Static `needs`/`fails`/`provide` capability contract (`anomalyco/blood` research, `7K14OLdGvu8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityContract {
    pub tool_id: String,
    pub needs: Vec<String>,
    #[serde(default)]
    pub fails: Vec<String>,
    #[serde(default)]
    pub has_dry_run: bool,
    #[serde(default)]
    pub provide_mock: String,
}

fn safe_ident(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Validates a static `needs`/`fails`/`provide` capability contract fail-closed.
pub fn validate_capability_contract(c: &CapabilityContract) -> Result<(), DynamicPackError> {
    if !safe_ident(&c.tool_id, 64) {
        return Err(DynamicPackError::InvalidId(c.tool_id.clone()));
    }
    if c.needs.is_empty()
        || c.needs.len() > MAX_CONTRACT_ENTRIES
        || c.fails.len() > MAX_CONTRACT_ENTRIES
    {
        return Err(DynamicPackError::EmptyMetadata(c.tool_id.clone()));
    }
    let mut has_net_none = false;
    let mut has_net_other = false;
    for raw in &c.needs {
        let cap = raw.trim().to_ascii_lowercase();
        if !ALLOWED_NEEDS_CAPS.contains(&cap.as_str()) {
            return Err(DynamicPackError::PolicyViolation(format!(
                "disallowed capability '{raw}'"
            )));
        }
        if cap == "net.none" {
            has_net_none = true;
        } else if cap.starts_with("net.") {
            has_net_other = true;
        }
    }
    if has_net_none && has_net_other {
        return Err(DynamicPackError::PolicyViolation(
            "net.none conflicts with network capability".to_string(),
        ));
    }
    for f in &c.fails {
        if !safe_ident(f, 64) {
            return Err(DynamicPackError::InvalidId(f.clone()));
        }
    }
    if c.has_dry_run && !safe_ident(&c.provide_mock, 64) {
        return Err(DynamicPackError::PolicyViolation(
            "has_dry_run requires valid provide_mock id".to_string(),
        ));
    }
    Ok(())
}

/// Verifies a detached hex Ed25519 signature over raw manifest bytes using `ring`.
pub fn verify_manifest_signature(
    raw_manifest: &[u8],
    public_key_hex: &str,
    signature_hex: &str,
) -> Result<(), DynamicPackError> {
    let pk_hex = public_key_hex.trim().to_ascii_lowercase();
    let sig_hex = signature_hex.trim().to_ascii_lowercase();
    if pk_hex.len() != 64 || sig_hex.len() != 128 {
        return Err(DynamicPackError::PolicyViolation(
            "invalid manifest key or signature length".to_string(),
        ));
    }
    let pk = hex::decode(&pk_hex)
        .map_err(|_| DynamicPackError::PolicyViolation("invalid public key hex".to_string()))?;
    let sig = hex::decode(&sig_hex)
        .map_err(|_| DynamicPackError::PolicyViolation("invalid signature hex".to_string()))?;
    let mut msg = Vec::with_capacity(PACK_SIGNATURE_DOMAIN.len() + raw_manifest.len());
    msg.extend_from_slice(PACK_SIGNATURE_DOMAIN.as_bytes());
    msg.extend_from_slice(raw_manifest);
    let verifier = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pk);
    verifier
        .verify(&msg, &sig)
        .map_err(|_| DynamicPackError::PolicyViolation("manifest signature mismatch".to_string()))
}
