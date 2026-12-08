// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/receipts.rs
// Purpose: SHA-256 / Ed25519 provenance receipts for MCP-NX decisions (profile rows
//          "Cryptographic SHA-256 / Ed25519 Provenance Binding", CAP-1339..1343).
//          A receipt binds one decision to the exact bytes it was about:
//            artifact   handle + full SHA-256 of the stored bytes      (CAP-1339)
//            routing    SHA-256 of the query + the ToolCard ids chosen (CAP-1340)
//            pins       the pinned tool id -> fingerprint map          (CAP-1341)
//            validation tool id, schema fingerprint, args SHA-256,
//                       verdict                                        (CAP-1342)
//            pipe       source reference, SHA-256 of the resolved value,
//                       target tool                                    (CAP-1343)
//          The body is canonical JSON; the receipt holds its SHA-256 and an Ed25519
//          signature over that digest plus the kind. Verification needs the signer's
//          public key, so a receipt cannot be re-signed by someone else unnoticed.
// Inputs:  decision facts produced by the other mcp_nx modules.
// Outputs: `Receipt` values; verification verdicts.
// Security controls:
//   - CWE-345 / CWE-347 / NIST SI-7, AU-10 (non-repudiation): Ed25519 from ring (vetted,
//     no home-made crypto), SHA-256 (FIPS 180-4).
//   - Key material: generated with ring's SystemRandom (CSPRNG) or loaded as PKCS#8 by
//     the caller from a secrets store; private keys are never serialised here.
//   - Post-quantum note: Ed25519 is not PQ-safe; receipts are short-lived audit
//     evidence. TODO(security): add ML-DSA (FIPS 204) once a vetted Rust crate is pinned.
// Dependencies: ring 0.17.14 (workspace pin), serde_json, hex.
// =============================================================================

use super::{sha256_hex, McpNxError, Result};
use crate::cache::canonicalize_json_value;
use ring::rand::SystemRandom;
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};

/// Receipt kinds, one per MCP-NX topic.
pub const KINDS: [&str; 7] = [
    "artifact",
    "routing",
    "pins",
    "validation",
    "pipe",
    "microtool",
    "synthesis",
];

/// A signed receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// One of [`KINDS`].
    pub kind: String,
    /// Canonical JSON body.
    pub body: Value,
    /// SHA-256 of the canonical body (hex).
    pub digest: String,
    /// Ed25519 signature over `"nxmcp-receipt-v1\0" kind "\0" digest` (hex).
    pub signature: String,
}

fn signed_message(kind: &str, digest: &str) -> Vec<u8> {
    format!("nxmcp-receipt-v1\u{0}{kind}\u{0}{digest}").into_bytes()
}

/// Ed25519 receipt signer.
pub struct ReceiptSigner {
    kp: Ed25519KeyPair,
}

impl ReceiptSigner {
    /// New signer with a fresh random key.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| McpNxError::Io("key generation".into()))?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| McpNxError::Io("key load".into()))?;
        Ok(Self { kp })
    }

    /// Public key bytes (32).
    pub fn public_key(&self) -> Vec<u8> {
        self.kp.public_key().as_ref().to_vec()
    }

    /// Signs a receipt body of `kind`.
    pub fn sign(&self, kind: &str, body: Value) -> Result<Receipt> {
        if !KINDS.contains(&kind) {
            return Err(McpNxError::Invalid("receipt kind".into()));
        }
        let body = canonicalize_json_value(&body);
        let digest = sha256_hex(body.to_string().as_bytes());
        let sig = self.kp.sign(&signed_message(kind, &digest));
        Ok(Receipt {
            kind: kind.into(),
            body,
            digest,
            signature: hex::encode(sig.as_ref()),
        })
    }
}

/// Verifies a receipt against a trusted public key.
///
/// # Errors
/// `Integrity` when the body does not hash to the digest or the signature is wrong.
pub fn verify(r: &Receipt, public_key: &[u8]) -> Result<()> {
    if !KINDS.contains(&r.kind.as_str()) {
        return Err(McpNxError::Invalid("receipt kind".into()));
    }
    let digest = sha256_hex(canonicalize_json_value(&r.body).to_string().as_bytes());
    if digest != r.digest {
        return Err(McpNxError::Integrity("receipt body changed".into()));
    }
    let sig =
        hex::decode(&r.signature).map_err(|_| McpNxError::Integrity("receipt signature".into()))?;
    signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
        .verify(&signed_message(&r.kind, &r.digest), &sig)
        .map_err(|_| McpNxError::Integrity("receipt signature".into()))
}

/// Body for an artifact receipt.
pub fn artifact_body(handle: &str, bytes: &[u8]) -> Value {
    json!({"handle": handle, "sha256": sha256_hex(bytes), "len": bytes.len()})
}

/// Body for a routing receipt.
pub fn routing_body(query: &str, selected: &[String], top_k: usize) -> Value {
    json!({"query_sha256": sha256_hex(query.as_bytes()), "selected": selected, "top_k": top_k})
}

/// Body for a pin-set receipt.
pub fn pins_body(pins: &std::collections::BTreeMap<String, String>) -> Value {
    json!({"pins": pins})
}

/// Body for a validation receipt.
pub fn validation_body(tool: &str, schema_fp: &str, args_sha256: &str, ok: bool) -> Value {
    json!({"tool": tool, "schema_fingerprint": schema_fp, "args_sha256": args_sha256, "verdict": if ok { "pass" } else { "refuse" }})
}

/// Body for a pipe receipt.
pub fn pipe_body(source_ref: &str, resolved: &Value, target_tool: &str) -> Value {
    let canon = canonicalize_json_value(resolved).to_string();
    json!({"source": source_ref, "resolved_sha256": sha256_hex(canon.as_bytes()), "target": target_tool})
}

/// Body for a micro-tool call receipt (CAP-1344): which code ran on which input and
/// produced which output, with the fuel it used.
pub fn microtool_body(
    tool: &str,
    code_sha256: &str,
    input: &[u8],
    output: &[u8],
    fuel_used: u64,
) -> Value {
    json!({"tool": tool, "code_sha256": code_sha256, "input_sha256": sha256_hex(input),
           "output_sha256": sha256_hex(output), "fuel_used": fuel_used})
}

/// Body for a synthesis receipt (CAP-1345): the verified code and the fixtures it passed.
pub fn synthesis_body(name: &str, code_sha256: &str, fixture_digests: &[String]) -> Value {
    json!({"name": name, "code_sha256": code_sha256, "fixtures": fixture_digests})
}
