//! File: claude-rust/core/src/audit.rs
//!
//! Purpose: the hash chain of the activity (audit) log. Each entry stores `prev`, the SHA-256 of the previous
//! entry's canonical JSON, so removing, reordering or editing an entry breaks every link after it. Port of
//! claude-ui `src/shared/audit.ts` and the line parser of claude-electron `src/main/audit-log.ts`; the file
//! store that uses it is `crate::audit_log`.
//! Inputs: entries read from `audit.jsonl` (untrusted: anyone with write access to the data folder can edit it),
//! and new decisions recorded by the app.
//! Outputs: new chained entries and a verification result.
//! Security:
//!  - Tamper evidence for the audit trail (NIST SP 800-53 AU-9, AU-10; ASVS V7.3.3). The chain detects changes;
//!    it cannot stop someone who can write the file from rewriting all of it, so the file is also owner-only.
//!  - The hash covers the canonical JSON of every field, so key order or white space cannot hide an edit
//!    (CWE-347). SHA-256 only (FIPS 180-4, NIST SC-13), from the RustCrypto `sha2` crate.
//!  - Fields are stripped of control characters and capped at 500 UTF-16 units, so an entry cannot forge extra
//!    lines in an exported log or grow without bound (CWE-117, CWE-400).
//!  - Time never goes backwards inside the chain, even if the system clock is changed (AU-8).
//!
//! Dependencies: sha2, serde_json, crate::canonical, crate::js.

use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

use crate::canonical::{canonical_json, GENESIS_HASH};
use crate::js::{json_f64, number_value, utf16_prefix};

/// Longest text kept in `target` and `detail` (and `action`).
pub const MAX_AUDIT_FIELD: usize = 500;

/// Decisions an entry may record.
pub const DECISIONS: [&str; 5] = ["allowed", "declined", "expired", "auto", "failed"];

static CONTROL_RUNS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]+").expect("static pattern"));
static HEX64: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("static pattern"));

/// SHA-256 of the UTF-8 bytes of `text`, as lower-case hex.
pub fn sha256_hex(text: &str) -> String {
    sha256_hex_bytes(text.as_bytes())
}

/// SHA-256 of `bytes`, as lower-case hex.
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Replaces runs of C0 controls and DEL with one space and keeps at most [`MAX_AUDIT_FIELD`] UTF-16 units
/// (CWE-117 log injection).
pub fn clean_field(text: &str) -> String {
    let flat = CONTROL_RUNS.replace_all(text, " ");
    utf16_prefix(&flat, MAX_AUDIT_FIELD)
}

/// SHA-256 (hex) of the canonical request an approval decision applies to: `{action, body}` with a missing body
/// written as null.
pub fn request_digest(action: &str, body: Option<&Value>) -> Result<String, String> {
    let wrapped = json!({ "action": action, "body": body.cloned().unwrap_or(Value::Null) });
    Ok(sha256_hex(&canonical_json(&wrapped)?))
}

/// One activity-log entry, exactly the fields the hash covers.
#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    /// Milliseconds since the Unix epoch (a JavaScript number; stored files may hold any finite number).
    pub ts: f64,
    pub action: String,
    pub target: String,
    pub decision: String,
    pub detail: String,
    pub digest: String,
    pub prev: String,
}

impl AuditEntry {
    /// The entry as a JSON object in the order the Electron variant writes it.
    pub fn to_value(&self) -> Value {
        json!({
            "seq": self.seq,
            "ts": number_value(self.ts),
            "action": self.action,
            "target": self.target,
            "decision": self.decision,
            "detail": self.detail,
            "digest": self.digest,
            "prev": self.prev,
        })
    }

    /// The text this entry's hash covers: all of its fields, `prev` included, as canonical JSON.
    pub fn canonical_text(&self) -> String {
        // Every field is a plain string or number, so this cannot exceed the depth limit.
        canonical_json(&self.to_value()).unwrap_or_default()
    }

    /// SHA-256 of [`Self::canonical_text`]: the `prev` the next entry must hold.
    pub fn hash(&self) -> String {
        sha256_hex(&self.canonical_text())
    }
}

/// Fields the caller supplies for a new entry; `seq`, `ts` and `prev` are filled in by [`chain_entry`].
#[derive(Clone, Debug)]
pub struct NewAuditEntry {
    pub action: String,
    pub target: String,
    pub decision: String,
    pub detail: String,
    pub digest: String,
}

/// Creates the next entry of the chain.
/// @param last the newest existing entry, or None for an empty log.
/// @param now milliseconds since the epoch (injectable for tests).
pub fn chain_entry(last: Option<&AuditEntry>, fields: &NewAuditEntry, now: f64) -> AuditEntry {
    let prev = last
        .map(AuditEntry::hash)
        .unwrap_or_else(|| GENESIS_HASH.to_string());
    AuditEntry {
        seq: last.map(|e| e.seq).unwrap_or(0) + 1,
        // SECURITY: time never goes backwards inside the chain (AU-8).
        ts: now.max(last.map(|e| e.ts).unwrap_or(0.0)),
        action: clean_field(&fields.action),
        target: clean_field(&fields.target),
        decision: fields.decision.clone(),
        detail: clean_field(&fields.detail),
        digest: fields.digest.clone(),
        prev,
    }
}

/// Result of checking a chain.
#[derive(Clone, Debug, PartialEq)]
pub struct ChainCheck {
    pub ok: bool,
    pub entries: usize,
    /// `seq` of the first entry whose link or numbering does not match, or None when the chain is intact.
    pub broken_at: Option<u64>,
}

impl ChainCheck {
    /// `{ok, entries, brokenAt}` for the bridge.
    pub fn to_value(&self) -> Value {
        json!({ "ok": self.ok, "entries": self.entries, "brokenAt": self.broken_at })
    }
}

/// Re-computes every link. Entries may come in any order; they are checked oldest first (stable sort by seq).
/// A log that was rotated starts at a later seq; its first `prev` links to the archived file, so only a log
/// starting at seq 1 must start from the genesis hash.
pub fn verify_chain(entries: &[AuditEntry]) -> ChainCheck {
    let mut sorted: Vec<&AuditEntry> = entries.iter().collect();
    sorted.sort_by_key(|e| e.seq);
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = sorted.first().map(|e| e.seq).unwrap_or(1);
    let rotated = expected_seq != 1;
    for (i, e) in sorted.iter().enumerate() {
        if e.seq != expected_seq || (!(i == 0 && rotated) && e.prev != expected_prev) {
            return ChainCheck {
                ok: false,
                entries: sorted.len(),
                broken_at: Some(e.seq),
            };
        }
        expected_prev = e.hash();
        expected_seq = e.seq + 1;
    }
    ChainCheck {
        ok: true,
        entries: sorted.len(),
        broken_at: None,
    }
}

/// Largest integer JavaScript represents exactly (`Number.MAX_SAFE_INTEGER`).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// Parses one stored line; returns None for anything that is not a well-formed entry (port of `parseAuditLine`).
/// SECURITY: every field is type- and format-checked, and only the eight known fields are kept, so extra keys in
/// an edited file cannot change what the hash covers (CWE-20).
pub fn parse_audit_line(line: &str) -> Option<AuditEntry> {
    let v: Value = serde_json::from_str(line).ok()?;
    let o = v.as_object()?;
    let seq = match o.get("seq") {
        Some(Value::Number(n)) => {
            let f = json_f64(n);
            if f.fract() == 0.0 && f > 0.0 && f <= MAX_SAFE_INTEGER {
                f as u64
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let ts = match o.get("ts") {
        Some(Value::Number(n)) if json_f64(n).is_finite() => json_f64(n),
        _ => return None,
    };
    let s = |k: &str| o.get(k).and_then(Value::as_str).map(str::to_string);
    let (action, target, detail) = (s("action")?, s("target")?, s("detail")?);
    let decision = s("decision").filter(|d| DECISIONS.contains(&d.as_str()))?;
    let digest = s("digest").filter(|d| HEX64.is_match(d))?;
    let prev = s("prev").filter(|d| HEX64.is_match(d))?;
    Some(AuditEntry {
        seq,
        ts,
        action,
        target,
        decision,
        detail,
        digest,
        prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(action: &str) -> NewAuditEntry {
        NewAuditEntry {
            action: action.into(),
            target: "t\nx".into(),
            decision: "allowed".into(),
            detail: "d".into(),
            digest: "a".repeat(64),
        }
    }

    #[test]
    fn chain_links_and_detects_edits() {
        let a = chain_entry(None, &fields("one"), 10.0);
        let b = chain_entry(Some(&a), &fields("two"), 5.0);
        assert_eq!(a.prev, GENESIS_HASH);
        assert_eq!(b.seq, 2);
        assert_eq!(b.ts, 10.0, "time never goes backwards");
        assert_eq!(a.target, "t x");
        assert!(verify_chain(&[b.clone(), a.clone()]).ok);
        let mut edited = a.clone();
        edited.detail = "changed".into();
        assert_eq!(verify_chain(&[edited, b]).broken_at, Some(2));
    }

    #[test]
    fn parses_only_well_formed_lines() {
        let a = chain_entry(None, &fields("one"), 10.0);
        let line = crate::js::to_js_json(&a.to_value());
        assert_eq!(parse_audit_line(&line), Some(a));
        assert_eq!(parse_audit_line("{\"seq\":0}"), None);
        assert_eq!(parse_audit_line("[1]"), None);
    }
}
