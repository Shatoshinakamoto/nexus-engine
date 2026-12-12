// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/approval.rs
// Purpose: Side-effect classification and the human-in-the-loop approval gate
//          (CAP-289). Every tool has a server-owned level: readonly | write |
//          destructive (from MCP annotations in catalog.rs; never from the request).
//            - readonly: runs at once and may be cached;
//            - write: runs, unless the policy flags writes for approval;
//            - destructive: always halts and returns a signed approval request card.
//          The card binds tool id, level, SHA-256 of the canonical arguments and an
//          expiry under HMAC-SHA256. Approving checks the signature, the expiry, that
//          the arguments are byte-for-byte the ones shown, and that the card was not
//          used before (one shot).
// Inputs:  tool specs, model arguments (untrusted), approval cards from the UI.
// Outputs: Decision::Run / Decision::NeedsApproval(card); approve verdicts.
// Security controls:
//   - NIST AC-3 / AC-6, OWASP LLM08: destructive actions need an explicit human yes.
//   - CWE-345 / CWE-353: HMAC-SHA256 (ring, FIPS 198-1 construction) over the card;
//     the key is >= 32 bytes and comes from the caller (secrets manager / CSPRNG).
//   - CWE-294 (replay): used card ids are remembered; expiry bounds the window.
//   - CWE-208: signature checked with ring's constant-time verify.
// Dependencies: ring 0.17.14 (workspace pin), getrandom, serde_json.
// =============================================================================

use super::catalog::ToolSpec;
use super::{McpNxError, Result};
use crate::cache::compute_canonical_args_hash;
use ring::hmac;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// A signed approval request shown to the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalCard {
    /// Random 128-bit id (hex).
    pub id: String,
    /// Tool id.
    pub tool: String,
    /// Side-effect level.
    pub level: String,
    /// SHA-256 of the canonical arguments.
    pub args_sha256: String,
    /// Expiry (ms since epoch).
    pub expires_ms: u64,
    /// HMAC-SHA256 over the fields above (hex).
    pub signature: String,
}

impl ApprovalCard {
    fn message(&self) -> String {
        json!({"id": self.id, "tool": self.tool, "level": self.level, "args": self.args_sha256, "exp": self.expires_ms}).to_string()
    }

    /// Parses the JSON form returned by [`ApprovalCard::to_json`] (untrusted: the signature is
    /// verified later by `approve`; here only field types and sizes are checked, CWE-20).
    pub fn from_json(v: &Value) -> Result<Self> {
        let s = |k: &str| -> Result<String> {
            v.get(k)
                .and_then(Value::as_str)
                .filter(|x| x.len() <= 512)
                .map(str::to_string)
                .ok_or_else(|| McpNxError::Invalid(format!("approval field {k}")))
        };
        Ok(Self {
            id: s("id")?,
            tool: s("tool")?,
            level: s("side_effect_level")?,
            args_sha256: s("args_sha256")?,
            expires_ms: v
                .get("expires_ms")
                .and_then(Value::as_u64)
                .ok_or_else(|| McpNxError::Invalid("approval field expires_ms".into()))?,
            signature: s("signature")?,
        })
    }

    /// JSON form for the UI / API response.
    pub fn to_json(&self) -> Value {
        json!({"type": "approval_request", "id": self.id, "tool": self.tool, "side_effect_level": self.level,
               "args_sha256": self.args_sha256, "expires_ms": self.expires_ms, "signature": self.signature})
    }
}

/// Gate decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Run now.
    Run {
        /// True for readonly tools (results may be cached).
        cacheable: bool,
    },
    /// Halt and show this card.
    NeedsApproval(ApprovalCard),
}

/// Most remembered used card ids.
pub const MAX_USED: usize = 65_536;

/// Approval gate.
pub struct ApprovalGate {
    key: hmac::Key,
    /// When true, `write` tools also need approval.
    pub writes_need_approval: bool,
    /// Card lifetime.
    pub ttl_ms: u64,
    used: BTreeSet<String>,
}

impl ApprovalGate {
    /// New gate with an HMAC key of at least 32 bytes.
    pub fn new(key: &[u8], writes_need_approval: bool, ttl_ms: u64) -> Result<Self> {
        if key.len() < 32 {
            return Err(McpNxError::Invalid(
                "approval key must be at least 32 bytes".into(),
            ));
        }
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            writes_need_approval,
            ttl_ms,
            used: BTreeSet::new(),
        })
    }

    /// Classifies a call and either lets it run or returns a signed card.
    pub fn check(&self, spec: &ToolSpec, args: &Value, now_ms: u64) -> Result<Decision> {
        match spec.side_effect.as_str() {
            "readonly" => return Ok(Decision::Run { cacheable: true }),
            "write" if !self.writes_need_approval => return Ok(Decision::Run { cacheable: false }),
            "write" | "destructive" => {}
            _ => return Err(McpNxError::Invalid("unknown side-effect level".into())),
        }
        let mut r = [0u8; 16];
        getrandom::getrandom(&mut r).map_err(|_| McpNxError::Io("random".into()))?;
        let mut card = ApprovalCard {
            id: hex::encode(r),
            tool: spec.id(),
            level: spec.side_effect.clone(),
            args_sha256: compute_canonical_args_hash(args),
            expires_ms: now_ms.saturating_add(self.ttl_ms),
            signature: String::new(),
        };
        card.signature = hex::encode(hmac::sign(&self.key, card.message().as_bytes()).as_ref());
        Ok(Decision::NeedsApproval(card))
    }

    /// The person approved `card`; checks it against the call about to run.
    ///
    /// # Errors
    /// `Integrity` for a bad signature, `Refused` for expiry, reuse, or a different
    /// tool/arguments than the card shows.
    pub fn approve(
        &mut self,
        card: &ApprovalCard,
        spec: &ToolSpec,
        args: &Value,
        now_ms: u64,
    ) -> Result<()> {
        let sig = hex::decode(&card.signature)
            .map_err(|_| McpNxError::Integrity("approval signature".into()))?;
        hmac::verify(&self.key, card.message().as_bytes(), &sig)
            .map_err(|_| McpNxError::Integrity("approval signature".into()))?;
        if now_ms > card.expires_ms {
            return Err(McpNxError::Refused("approval expired".into()));
        }
        if card.tool != spec.id() || card.args_sha256 != compute_canonical_args_hash(args) {
            return Err(McpNxError::Refused(
                "approval was for a different call".into(),
            ));
        }
        if self.used.contains(&card.id) {
            return Err(McpNxError::Refused("approval already used".into()));
        }
        if self.used.len() >= MAX_USED {
            return Err(McpNxError::Limit("approval memory".into()));
        }
        self.used.insert(card.id.clone());
        Ok(())
    }
}
