//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-detect/src/capability_status.rs
// Security: NIST SP 800-53 SI-10, CWE-20, CWE-200, CWE-400 (task id checks, display-safe bounded evidence).
// Purpose: Capability status transitions (`UNX-TAX-10`): for one subject and
//          one task, what the record declares, what a probe verified, and
//          what a failed probe or an invalidating event did to it.
//
// A capability's status is carried separately from the Tag Record's trust:
// `declared_trust` is what the record claims (declared / derived / guessed),
// `verified` is what a successful probe proved on this machine. The two are
// independent fields - a failure never erases what the record declares, and
// a verification never upgrades declared trust (UNX-SR-09).
//
// States and transitions:
//   Untracked -> Declared      the record names the capability
//   Revoked   -> Declared      a re-scan re-declares it
//   Declared  -> Probed        a probe succeeds
//   Failed    -> Probed        a later probe succeeds (re-verified)
//   Revoked   -> Probed        re-verified after an invalidating event
//   Declared | Probed -> Failed  a probe fails: the capability moves out of
//                                `available`; the stored verification is
//                                dropped, the declared trust stays
//   Declared | Probed -> Revoked an invalidating event: the backend version
//                                changed, the file digest changed, or policy
//                                blocked the subject
//
// Every transition carries its evidence, and every transition has a test.
//
// Security posture:
//   - CWE-20: task ids are shape-checked; unknown tasks are the caller's
//     registry concern and are validated before a record is built.
//   - CWE-200 / CWE-400: evidence text is display-safe and length-capped;
//     the ledger is data, never a path carrier.
// =============================================================================

//! Capability status transitions (`UNX-TAX-10`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// State of one capability on one subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityState {
    /// The record does not name it.
    Untracked,
    /// The record declares it; no probe has spoken.
    Declared,
    /// A probe verified it on this machine.
    Probed,
    /// The last probe failed.
    Failed,
    /// An invalidating event (backend version, file digest, policy).
    Revoked,
}

/// A failed probe, with its evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeFailure {
    /// Task id.
    pub task: String,
    /// Backend name.
    pub backend: String,
    /// Backend version at the time of the probe.
    pub backend_version: String,
    /// Display-safe reason.
    pub reason: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub failed_at: String,
}

/// Status of one capability, with declared and verified held separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityStatus {
    /// Task id.
    pub task: String,
    /// Current state.
    pub state: CapabilityState,
    /// What the record declares and with what trust. Never erased by a
    /// probe; a probe failure leaves it untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_trust: Option<String>,
    /// What a successful probe proved. Dropped by a failure or an
    /// invalidating event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<crate::record::Verification>,
    /// The last failed probe, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<ProbeFailure>,
    /// Evidence for the current state.
    pub evidence: String,
}

/// The per-subject ledger, keyed by task id.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusLedger {
    /// Statuses by task id.
    pub statuses: BTreeMap<String, CapabilityStatus>,
}

/// Task-id shape: lowercase token, `:` allowed for `nx:` extensions.
fn is_task_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b':'))
}

/// Evidence text: display-safe and bounded (`CWE-200`, `CWE-400`).
fn evidence(text: &str) -> Result<String, String> {
    let t = text.trim();
    if t.is_empty() || t.len() > 256 {
        return Err("capability status: evidence length".to_string());
    }
    if crate::record::looks_local(t) {
        return Err("capability status: evidence carries a local detail".to_string());
    }
    Ok(t.to_string())
}

/// Backend name and version shape.
fn is_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(
            |c| matches!(c, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b' '),
        )
}

/// `true` when the capability can be offered to the user right now: declared
/// or probed, not failed and not revoked. A probe failure moves a capability
/// out of `available` (`UNX-TAX-10`).
pub fn is_available(status: Option<&CapabilityStatus>) -> bool {
    matches!(
        status.map(|s| s.state),
        Some(CapabilityState::Declared) | Some(CapabilityState::Probed)
    )
}

impl StatusLedger {
    /// Declares a capability from the record's task tag. Valid from
    /// Untracked and Revoked; evidence names the declared trust. A declared
    /// capability is `available` (it may run) until something invalidates it.
    pub fn declare(
        &mut self,
        task: &str,
        declared_trust: &str,
        note: &str,
    ) -> Result<&CapabilityStatus, String> {
        if !is_task_id(task) {
            return Err("capability status: task id".to_string());
        }
        if !matches!(declared_trust, "declared" | "derived" | "guessed") {
            return Err("capability status: declared trust".to_string());
        }
        if note.trim().is_empty() {
            return Err("capability status: evidence length".to_string());
        }
        let ev = evidence(&format!("record declares it ({declared_trust}); {note}"))?;
        let status = self
            .statuses
            .entry(task.to_string())
            .or_insert_with(|| CapabilityStatus {
                task: task.to_string(),
                state: CapabilityState::Untracked,
                declared_trust: None,
                verified: None,
                failed: None,
                evidence: String::new(),
            });
        match status.state {
            CapabilityState::Untracked | CapabilityState::Revoked => {
                status.state = CapabilityState::Declared;
                status.declared_trust = Some(declared_trust.to_string());
                status.evidence = ev;
            }
            _ => {
                // Already declared or better: refresh the trust, keep state.
                status.declared_trust = Some(declared_trust.to_string());
                status.evidence = ev;
            }
        }
        Ok(self.statuses.get(task).expect("just inserted"))
    }

    /// A probe succeeded: the capability is `Probed` and its verification is
    /// stored (replacing an older one). Valid from every state.
    pub fn record_probe_success(
        &mut self,
        task: &str,
        backend: &str,
        backend_version: &str,
        verified_at: &str,
    ) -> Result<&CapabilityStatus, String> {
        if !is_task_id(task) {
            return Err("capability status: task id".to_string());
        }
        if !is_name(backend, 64) || !is_name(backend_version, 32) {
            return Err("capability status: backend name or version".to_string());
        }
        let status = self
            .statuses
            .entry(task.to_string())
            .or_insert_with(|| CapabilityStatus {
                task: task.to_string(),
                state: CapabilityState::Untracked,
                declared_trust: None,
                verified: None,
                failed: None,
                evidence: String::new(),
            });
        status.state = CapabilityState::Probed;
        status.verified = Some(crate::record::Verification {
            task: task.to_string(),
            backend: backend.to_string(),
            backend_version: backend_version.to_string(),
            verified_at: verified_at.to_string(),
        });
        status.failed = None;
        status.evidence = evidence(&format!("probe succeeded on {backend} {backend_version}"))?;
        Ok(self.statuses.get(task).expect("just inserted"))
    }

    /// A probe failed: the capability moves out of `available`, the stored
    /// verification is dropped, and the declared trust is untouched.
    /// Valid from every state.
    pub fn record_probe_failure(
        &mut self,
        task: &str,
        backend: &str,
        backend_version: &str,
        reason: &str,
        failed_at: &str,
    ) -> Result<&CapabilityStatus, String> {
        if !is_task_id(task) {
            return Err("capability status: task id".to_string());
        }
        if !is_name(backend, 64) || !is_name(backend_version, 32) {
            return Err("capability status: backend name or version".to_string());
        }
        let reason = evidence(reason)?;
        let status = self
            .statuses
            .entry(task.to_string())
            .or_insert_with(|| CapabilityStatus {
                task: task.to_string(),
                state: CapabilityState::Untracked,
                declared_trust: None,
                verified: None,
                failed: None,
                evidence: String::new(),
            });
        status.state = CapabilityState::Failed;
        status.verified = None;
        status.failed = Some(ProbeFailure {
            task: task.to_string(),
            backend: backend.to_string(),
            backend_version: backend_version.to_string(),
            reason: reason.clone(),
            failed_at: failed_at.to_string(),
        });
        status.evidence = evidence(&format!(
            "probe failed on {backend} {backend_version}; see the failure record"
        ))?;
        Ok(self.statuses.get(task).expect("just inserted"))
    }

    /// An invalidating event: the backend's version changed. Every `Probed`
    /// entry for that backend is revoked (its verification no longer speaks
    /// for the new version). Returns how many were revoked.
    pub fn expire_backend(&mut self, backend: &str, new_version: &str) -> Result<usize, String> {
        if !is_name(backend, 64) {
            return Err("capability status: backend name".to_string());
        }
        let ev = evidence(&format!("backend {backend} changed to {new_version}"))?;
        let mut n = 0usize;
        for status in self.statuses.values_mut() {
            if let Some(v) = &status.verified {
                if v.backend == backend && status.state == CapabilityState::Probed {
                    status.state = CapabilityState::Revoked;
                    status.verified = None;
                    status.evidence = ev.clone();
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    /// An invalidating event: the file digest changed or policy blocked the
    /// subject. Everything declared or probed is revoked. Returns how many.
    pub fn revoke_all(&mut self, reason: &str) -> Result<usize, String> {
        let ev = evidence(reason)?;
        let mut n = 0usize;
        for status in self.statuses.values_mut() {
            if matches!(
                status.state,
                CapabilityState::Declared | CapabilityState::Probed
            ) {
                status.state = CapabilityState::Revoked;
                status.verified = None;
                status.evidence = ev.clone();
                n += 1;
            }
        }
        Ok(n)
    }

    /// The status of one task, if tracked.
    pub fn get(&self, task: &str) -> Option<&CapabilityStatus> {
        self.statuses.get(task)
    }

    /// True when the capability is `available` (declared or probed, not
    /// failed, not revoked). An untracked capability is not available.
    pub fn is_available(&self, task: &str) -> bool {
        is_available(self.statuses.get(task))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "text-to-image";

    #[test]
    fn declare_moves_untracked_to_declared_and_is_available() {
        let mut l = StatusLedger::default();
        let s = l.declare(T, "derived", "rule pack v1").expect("declare");
        assert_eq!(s.state, CapabilityState::Declared);
        assert_eq!(s.declared_trust.as_deref(), Some("derived"));
        assert!(s.verified.is_none());
        assert!(s.evidence.contains("rule pack v1"));
        assert!(l.is_available(T));
    }

    #[test]
    fn probe_success_moves_declared_to_probed_and_stores_the_verification() {
        let mut l = StatusLedger::default();
        l.declare(T, "declared", "site sidecar").expect("declare");
        let s = l
            .record_probe_success(T, "nexus-runtime", "1.4.0", "2026-11-26T00:00:00Z")
            .expect("probe");
        assert_eq!(s.state, CapabilityState::Probed);
        let v = s.verified.as_ref().expect("verification stored");
        assert_eq!(v.backend, "nexus-runtime");
        assert_eq!(v.backend_version, "1.4.0");
        assert!(l.is_available(T));
    }

    #[test]
    fn probe_failure_moves_a_capability_out_of_available_and_keeps_the_declared_trust() {
        let mut l = StatusLedger::default();
        l.declare(T, "derived", "rule pack v1").expect("declare");
        l.record_probe_success(T, "nexus-runtime", "1.4.0", "2026-11-26T00:00:00Z")
            .expect("probe");
        let s = l
            .record_probe_failure(
                T,
                "nexus-runtime",
                "1.4.0",
                "out of memory",
                "2026-11-26T00:05:00Z",
            )
            .expect("failure");
        assert_eq!(s.state, CapabilityState::Failed);
        // Declared versus verified as separate fields: the declared trust is
        // untouched; the verification is dropped.
        assert_eq!(s.declared_trust.as_deref(), Some("derived"));
        assert!(s.verified.is_none());
        let f = s.failed.as_ref().expect("failure evidence");
        assert_eq!(f.reason, "out of memory");
        assert!(s.evidence.contains("probe failed on nexus-runtime"));
        assert!(
            !l.is_available(T),
            "a probe failure moves it out of available"
        );
    }

    #[test]
    fn a_later_probe_succeeds_after_a_failure() {
        let mut l = StatusLedger::default();
        l.declare(T, "derived", "rule pack v1").expect("declare");
        l.record_probe_failure(
            T,
            "nexus-runtime",
            "1.4.0",
            "out of memory",
            "2026-11-26T00:05:00Z",
        )
        .expect("failure");
        let s = l
            .record_probe_success(T, "nexus-runtime", "1.4.1", "2026-11-26T01:00:00Z")
            .expect("re-probe");
        assert_eq!(s.state, CapabilityState::Probed);
        assert!(s.failed.is_none(), "the failure evidence is replaced");
        assert!(l.is_available(T));
    }

    #[test]
    fn a_backend_version_change_revokes_probed_capabilities() {
        let mut l = StatusLedger::default();
        l.declare(T, "derived", "rule pack v1").expect("declare");
        l.record_probe_success(T, "nexus-runtime", "1.4.0", "2026-11-26T00:00:00Z")
            .expect("probe");
        let n = l.expire_backend("nexus-runtime", "1.5.0").expect("expire");
        assert_eq!(n, 1);
        let s = l.get(T).expect("tracked");
        assert_eq!(s.state, CapabilityState::Revoked);
        assert!(s.verified.is_none());
        assert!(s.evidence.contains("1.5.0"));
        assert!(!l.is_available(T));
        // A re-scan re-declares; a re-probe re-verifies.
        l.declare(T, "derived", "re-scan").expect("re-declare");
        assert!(l.is_available(T));
        l.record_probe_success(T, "nexus-runtime", "1.5.0", "2026-11-26T02:00:00Z")
            .expect("re-probe");
        assert!(l.is_available(T));
    }

    #[test]
    fn revoke_all_covers_declared_and_probed_but_not_failed() {
        let mut l = StatusLedger::default();
        l.declare("text-generation", "declared", "site sidecar")
            .expect("declare");
        l.declare(T, "derived", "rule pack v1").expect("declare");
        l.record_probe_success(T, "nexus-runtime", "1.4.0", "2026-11-26T00:00:00Z")
            .expect("probe");
        l.record_probe_failure(
            "text-ranking",
            "nexus-runtime",
            "1.4.0",
            "bad seed",
            "2026-11-26T00:06:00Z",
        )
        .expect("failure");
        let n = l.revoke_all("the file digest changed").expect("revoke");
        assert_eq!(n, 2, "declared and probed; the failed one is already out");
        assert!(!l.is_available(T));
        assert!(!l.is_available("text-generation"));
        assert_eq!(
            l.get("text-ranking").expect("tracked").state,
            CapabilityState::Failed
        );
        assert!(l.get(T).expect("tracked").evidence.contains("digest"));
    }

    #[test]
    fn malformed_input_is_refused() {
        let mut l = StatusLedger::default();
        assert!(l.declare("Not A Task Id!", "derived", "x").is_err());
        assert!(
            l.declare(T, "verified", "x").is_err(),
            "verified is not a record trust"
        );
        assert!(l.declare(T, "derived", "").is_err());
        assert!(l.record_probe_success(T, "bad/path", "1.0", "t").is_err());
        assert!(l
            .record_probe_failure(T, "nexus-runtime", "1.4.0", "/home/x", "t")
            .is_err());
        assert!(l.expire_backend("bad/name!", "1.0").is_err());
        assert!(l.revoke_all("").is_err());
        // Nothing was created by the refused calls.
        assert!(l.get(T).is_none());
    }

    #[test]
    fn an_untracked_capability_is_not_available() {
        let l = StatusLedger::default();
        assert!(!l.is_available(T));
        assert!(!is_available(None));
    }
}
