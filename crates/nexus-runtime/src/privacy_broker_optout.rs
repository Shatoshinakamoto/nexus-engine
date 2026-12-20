//! Native Rust Port of `f-ck_data_brokers` (`gary23w/f-ck_data_brokers`, MIT):
//! CCPA / GDPR Data-Broker Opt-Out & Deletion Request Generator with mandatory
//! human Send-Lock confirmation, strict broker contact validation (CWE-20),
//! redacted audit logs (CWE-200), and optional external Python script fallback.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivacyOptOutBackend {
    NativeRustPrivacyShield,
    ExternalPythonScript,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataBrokerEntry {
    pub broker_id: String,
    pub name: String,
    pub privacy_email: String,
    pub jurisdiction: String, // "CCPA" | "GDPR" | "BOTH"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptOutDraft {
    pub broker_id: String,
    pub recipient_email: String,
    pub subject: String,
    pub body: String,
    pub audit_receipt_sha256: String,
    pub dry_run_only: bool,
}

pub fn validate_privacy_email(email: &str) -> Result<(), String> {
    let e = email.trim();
    if e.is_empty()
        || e.len() > 254
        || e.contains('\r')
        || e.contains('\n')
        || !e.contains('@')
        || !e
            .split('@')
            .nth(1)
            .map(|d| d.contains('.'))
            .unwrap_or(false)
    {
        return Err("invalid broker privacy email (CWE-20/CWE-93)".into());
    }
    Ok(())
}

/// Generate a CCPA/GDPR deletion & opt-out request draft.
/// Never auto-sends without explicit `user_confirmed_send == true`.
pub fn draft_broker_deletion_request(
    broker: &DataBrokerEntry,
    requester_name: &str,
    requester_state_or_country: &str,
    user_confirmed_send: bool,
) -> Result<OptOutDraft, String> {
    validate_privacy_email(&broker.privacy_email)?;
    if requester_name.trim().is_empty() {
        return Err("requester_name required".into());
    }
    let subject = format!(
        "Formal Data Deletion & Do-Not-Sell Request ({}) — {}",
        broker.jurisdiction, broker.name
    );
    let body = format!(
        "To {} Privacy Team,\n\nPursuant to applicable privacy law ({}), I ({}, {}) formally request deletion of all personal data held about me and opt out of any sale or sharing of my personal information.\n\nPlease confirm completion in writing.\n",
        broker.name, broker.jurisdiction, requester_name.trim(), requester_state_or_country.trim()
    );
    // SECURITY (CWE-200): hash only broker_id + jurisdiction so PII is never stored in audit logs.
    let mut h = Sha256::new();
    h.update(broker.broker_id.as_bytes());
    h.update(b":");
    h.update(broker.jurisdiction.as_bytes());
    let receipt = hex::encode(h.finalize());

    Ok(OptOutDraft {
        broker_id: broker.broker_id.clone(),
        recipient_email: broker.privacy_email.clone(),
        subject,
        body,
        audit_receipt_sha256: receipt,
        dry_run_only: !user_confirmed_send,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_broker_optout_validates_email_and_enforces_send_lock() {
        let broker = DataBrokerEntry {
            broker_id: "broker-example-01".into(),
            name: "Example Data Aggregator".into(),
            privacy_email: "privacy@example-broker.test".into(),
            jurisdiction: "CCPA/GDPR".into(),
        };
        let dry = draft_broker_deletion_request(&broker, "Jane Doe", "CA, USA", false).unwrap();
        assert!(dry.dry_run_only);
        assert_eq!(dry.audit_receipt_sha256.len(), 64);

        let confirmed =
            draft_broker_deletion_request(&broker, "Jane Doe", "CA, USA", true).unwrap();
        assert!(!confirmed.dry_run_only);

        // Header injection (CRLF) must be refused (CWE-93)
        let bad = DataBrokerEntry {
            privacy_email: "privacy@example.test\r\nBcc: evil@attacker.test".into(),
            ..broker
        };
        assert!(draft_broker_deletion_request(&bad, "Jane Doe", "CA", false).is_err());
    }
}
