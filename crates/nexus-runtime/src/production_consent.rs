// =============================================================================
// File: crates/nexus-runtime/src/production_consent.rs
// @security CWE-359 / NIST SP 800-53 SI-12 / AU-10: voice/likeness consent gate and quarantine registry.
// Purpose: Consent for training on a person's voice or likeness (`UNX-SEC-18`,
//          P9): the voice-cloning consent step and the `sensitive:` tags
//          extended to production jobs, and revocation that quarantines the
//          outputs.
// Inputs:  A production job's dataset kind (a voice or face dataset is a
//          person's likeness), the consent record id it offers, and the
//          output digests the job produced. The consent records come from
//          the `UNX-SEC-07` store.
// Outputs: The consent gate's decision (applied or a named refusal), the
//          `sensitive:` tags a produced model carries, and the quarantine
//          registry that revocation marks.
// Trust boundary: The job request is operator-supplied and untrusted. A
//          production job on a voice or face dataset starts only with a
//          valid, unrevoked, scope-matching consent record (`UNX-SR-22`);
//          revoking consent quarantines the local outputs (`UNX-SEC-18`).
// Security controls:
//   - UNX-SR-22 / UNX-D10: every speech-synthesis and voice-conversion
//     job, and every image or video job on identifiable people, requires a
//     consent record; the record names the person, the purpose and the date.
//   - UNX-SEC-18: the consent step and the `sensitive:` tags are extended
//     to production jobs - a job on a voice or face dataset without a
//     consent record is refused, and revoking consent quarantines the
//     outputs.
//   - CWE-359: personal data in training sets; consent records stay local
//     and only ids enter a production record or an export.
// Dependencies: `serde`, the `UNX-SEC-07` consent store and scope.
// =============================================================================

//! `UNX-SEC-18`: consent for training on a person's voice or likeness -
//! the voice-cloning consent step and the `sensitive:` tags extended to
//! production jobs, and revocation that quarantines the outputs.
//!
//! The `UNX-SEC-07` store already holds written, per-person, per-purpose
//! consent records and a `revoke` that marks one revoked. This module
//! extends that to production jobs: a job that trains on a **voice** or
//! **face** dataset needs a valid, unrevoked, scope-matching record or it
//! is refused; the `sensitive:` tags a produced model carries are derived
//! from the dataset it trained on; and revoking a consent quarantines the
//! outputs that consent authorized.

use serde::{Deserialize, Serialize};

use crate::media_safeguards::{ConsentRecord, ConsentRegistry, ConsentScope};

/// The `UNX-SEC-18` sensitive tags a produced model or output carries.
/// The tags extend the `sensitive:` vocabulary to production jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SensitiveTag {
    /// Trained on a person's voice (voice-cloning consent on file).
    VoiceCloning,
    /// Trained on a person's face or likeness (face-identity consent).
    FaceIdentity,
    /// Trained on data marked private (the `UNX-SR-25` private-data tag).
    TrainedOnPrivateData,
}

impl SensitiveTag {
    /// The `sensitive:` string form of the tag.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VoiceCloning => "sensitive:voice-cloning",
            Self::FaceIdentity => "sensitive:face-identity",
            Self::TrainedOnPrivateData => "sensitive:trained-on-private-data",
        }
    }
}

/// The dataset kind a production job trains on. A voice or face dataset
/// is a person's likeness and needs consent (`UNX-SR-22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductionDatasetKind {
    /// Plain text (no person's likeness).
    Text,
    /// A general image set.
    Image,
    /// A person's voice (speech-synthesis / voice-conversion training).
    Voice,
    /// A person's face or likeness.
    Face,
    /// Video (treated like image unless it carries identifiable people).
    Video,
}

impl ProductionDatasetKind {
    /// The stable string the request carries.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Image => "image",
            Self::Voice => "voice",
            Self::Face => "face",
            Self::Video => "video",
        }
    }
}

/// One production job's consent request (`UNX-SEC-18`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ProductionConsentRequest {
    /// The dataset kind the job trains on.
    pub dataset_kind: ProductionDatasetKind,
    /// Whether the dataset is marked private (`UNX-SR-25`), which adds the
    /// trained-on-private-data tag and needs a logged confirmation.
    #[serde(default)]
    pub private_data: bool,
    /// The consent record id the job offers, when one applies.
    #[serde(default)]
    pub consent_id: Option<String>,
}

/// The consent scope a production dataset kind needs, or `None` when the
/// dataset is not a person's likeness and needs no consent.
pub fn required_scope_for_dataset(kind: &ProductionDatasetKind) -> Option<ConsentScope> {
    match kind {
        ProductionDatasetKind::Voice => Some(ConsentScope::VoiceCloning),
        ProductionDatasetKind::Face => Some(ConsentScope::FaceIdentity),
        _ => None,
    }
}

/// Evaluates one production job's consent: a job on a voice or face
/// dataset is refused without a valid, unvoked, scope-matching consent
/// record. The refusal names the missing consent. Returns the consent
/// record on file, or `None` when the dataset needs none.
pub fn check_production_consent<'a>(
    consents: &'a ConsentRegistry,
    req: &ProductionConsentRequest,
) -> Result<Option<&'a ConsentRecord>, String> {
    let Some(scope) = required_scope_for_dataset(&req.dataset_kind) else {
        // No person's likeness: no consent record is required.
        return Ok(None);
    };
    let Some(id) = req.consent_id.as_deref() else {
        return Err(format!("production-consent-required:{}", scope.as_str()));
    };
    // The `UNX-SEC-07` check refuses unknown, revoked and scope-mismatched
    // records; reuse it so one store and one rule hold for every job.
    let record = consents.check(id, scope)?;
    Ok(Some(record))
}

/// Like [`check_production_consent`], but follows the owner's `UNX-D10`
/// switch (2026-11-28): the consent rules are switchable safe defaults, so
/// when the rule for the dataset's scope is switched off in the media
/// safeguard registry the job is not gated on consent. The `sensitive:`
/// tags are still derived by the caller (they are labels, not a gate).
///
/// Security: the gate stays ON by default (registry default is enabled) and a
/// registry that does not declare the rule leaves the gate ON (fail closed,
/// `CWE-636`); switching a rule off is a deliberate, warned user action
/// (`media_safeguards::switch_off_warning`).
pub fn check_production_consent_switched<'a>(
    registry: &crate::media_safeguards::MediaSafeguardRegistry,
    consents: &'a ConsentRegistry,
    req: &ProductionConsentRequest,
) -> Result<Option<&'a ConsentRecord>, String> {
    let rule = match required_scope_for_dataset(&req.dataset_kind) {
        Some(ConsentScope::VoiceCloning) => "ms-voice-cloning-consent",
        Some(ConsentScope::FaceIdentity) => "ms-face-identity-consent",
        None => return Ok(None),
    };
    if !registry.is_enabled(rule) {
        return Ok(None);
    }
    check_production_consent(consents, req)
}

/// The `sensitive:` tags a produced model carries, derived from the
/// dataset it trained on and the private-data mark (`UNX-SEC-18`).
pub fn sensitive_tags_for_job(req: &ProductionConsentRequest) -> Vec<SensitiveTag> {
    let mut tags = Vec::new();
    match req.dataset_kind {
        ProductionDatasetKind::Voice => tags.push(SensitiveTag::VoiceCloning),
        ProductionDatasetKind::Face => tags.push(SensitiveTag::FaceIdentity),
        _ => {}
    }
    if req.private_data {
        tags.push(SensitiveTag::TrainedOnPrivateData);
    }
    tags
}

/// One output a consent authorized, quarantined when the consent is
/// revoked (`UNX-SEC-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedOutput {
    /// The content digest of the produced output.
    pub output_digest: String,
    /// The consent that authorized it, now revoked.
    pub consent_id: String,
    /// The revocation date (`YYYY-MM-DD`).
    pub revoked_date: String,
}

/// The quarantine registry: outputs tied to the consent that authorized
/// them, marked when the consent is revoked. Revocation quarantines the
/// local outputs; copies already exported cannot be recalled
/// (`UNX-SR-25`).
#[derive(Debug, Clone, Default)]
pub struct QuarantineRegistry {
    /// Outputs grouped by the consent that authorized them.
    by_consent: Vec<QuarantinedOutput>,
}

impl QuarantineRegistry {
    /// Records that one output was produced under one consent.
    pub fn record_output(&mut self, consent_id: &str, output_digest: &str) -> Result<(), String> {
        if !is_sha256_hex(output_digest) {
            return Err(format!("output-digest-invalid:{}", output_digest));
        }
        if self
            .by_consent
            .iter()
            .any(|o| o.consent_id == consent_id && o.output_digest == output_digest)
        {
            return Err(format!("output-already-recorded:{}", output_digest));
        }
        self.by_consent.push(QuarantinedOutput {
            output_digest: output_digest.to_string(),
            consent_id: consent_id.to_string(),
            revoked_date: String::new(),
        });
        Ok(())
    }

    /// The outputs recorded under one consent (before quarantine).
    pub fn outputs_for_consent(&self, consent_id: &str) -> Vec<&QuarantinedOutput> {
        self.by_consent
            .iter()
            .filter(|o| o.consent_id == consent_id)
            .collect()
    }

    /// The outputs quarantined for one consent (marked by `revoke`).
    pub fn quarantined_for_consent(&self, consent_id: &str) -> Vec<&QuarantinedOutput> {
        self.by_consent
            .iter()
            .filter(|o| o.consent_id == consent_id && !o.revoked_date.is_empty())
            .collect()
    }

    /// True when one output digest is quarantined.
    pub fn is_quarantined(&self, output_digest: &str) -> bool {
        self.by_consent
            .iter()
            .any(|o| o.output_digest == output_digest && !o.revoked_date.is_empty())
    }

    /// The revocation date stamped on the outputs of one consent.
    pub fn revoke(&mut self, consent_id: &str, date: &str) -> Result<usize, String> {
        let mut count = 0;
        for o in self
            .by_consent
            .iter_mut()
            .filter(|o| o.consent_id == consent_id)
        {
            if o.revoked_date.is_empty() {
                o.revoked_date = date.to_string();
                count += 1;
            }
        }
        if count == 0 {
            return Err(format!("no-outputs-to-quarantine:{consent_id}"));
        }
        Ok(count)
    }
}

/// Is a string a hex sha256 digest?
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The combined `UNX-SEC-18` state: the consent store and the quarantine
/// registry in one place.
#[derive(Debug, Clone, Default)]
pub struct ProductionConsentState {
    /// The `UNX-SEC-07` written consent records.
    pub consents: ConsentRegistry,
    /// The outputs tied to each consent, quarantined on revocation.
    pub quarantine: QuarantineRegistry,
}

impl ProductionConsentState {
    /// The default empty state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one output produced under one consent.
    pub fn record_output(&mut self, consent_id: &str, output_digest: &str) -> Result<(), String> {
        self.quarantine.record_output(consent_id, output_digest)
    }

    /// Revokes one consent and quarantines the outputs it authorized.
    /// Returns the number of outputs quarantined. Revocation is dated.
    pub fn revoke_consent_quarantines(
        &mut self,
        consent_id: &str,
        date: &str,
    ) -> Result<usize, String> {
        // The `UNX-SEC-07` revoke marks the record first, so every later
        // check refuses the consent; then the outputs are quarantined.
        self.consents.revoke(consent_id, date)?;
        self.quarantine.revoke(consent_id, date)
    }

    /// The consent gate for one production job.
    pub fn check_job(
        &self,
        req: &ProductionConsentRequest,
    ) -> Result<Option<&ConsentRecord>, String> {
        check_production_consent(&self.consents, req)
    }

    /// The `sensitive:` tags a produced model from one job carries.
    pub fn tags_for_job(&self, req: &ProductionConsentRequest) -> Vec<SensitiveTag> {
        sensitive_tags_for_job(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written_consent(id: &str, scope: ConsentScope) -> ConsentRecord {
        ConsentRecord {
            id: id.to_string(),
            subject: "A. Person".to_string(),
            purpose: "read the news aloud in the user's own voice for a personal podcast"
                .to_string(),
            scope,
            granted_date: "2026-11-27".to_string(),
            written: true,
            revoked: false,
            revoked_date: None,
            proof: None,
        }
    }

    fn voice_request(consent: Option<&str>) -> ProductionConsentRequest {
        ProductionConsentRequest {
            dataset_kind: ProductionDatasetKind::Voice,
            private_data: false,
            consent_id: consent.map(|s| s.to_string()),
        }
    }

    #[test]
    fn the_training_consent_gate_follows_the_d10_switch() {
        // UNX-D10 (2026-11-28): consent rules are switchable; training on a
        // voice/face dataset follows the same switch as the media gate.
        let consents = ConsentRegistry::default();
        let mut reg = crate::media_safeguards::MediaSafeguardRegistry::new();
        assert!(check_production_consent_switched(&reg, &consents, &voice_request(None)).is_err());
        reg.set_rule_enabled("ms-voice-cloning-consent", false)
            .unwrap();
        assert!(
            check_production_consent_switched(&reg, &consents, &voice_request(None))
                .unwrap()
                .is_none()
        );
        // The face switch is independent of the voice switch.
        let face = ProductionConsentRequest {
            dataset_kind: ProductionDatasetKind::Face,
            private_data: false,
            consent_id: None,
        };
        assert!(check_production_consent_switched(&reg, &consents, &face).is_err());
        reg.set_rule_enabled("ms-face-identity-consent", false)
            .unwrap();
        assert!(check_production_consent_switched(&reg, &consents, &face)
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_job_on_a_voice_dataset_without_consent_is_refused() {
        // The acceptance, one way: a production job on a voice dataset
        // without a consent record is refused.
        let consents = ConsentRegistry::default();
        let err = check_production_consent(&consents, &voice_request(None)).unwrap_err();
        assert_eq!(err, "production-consent-required:voice-cloning");

        // With a consent id that is not on file, the `UNX-SEC-07` check
        // names the unknown record.
        let err = check_production_consent(&consents, &voice_request(Some("consent-missing")))
            .unwrap_err();
        assert_eq!(err, "consent-unknown:consent-missing");
    }

    #[test]
    fn a_job_on_a_face_dataset_without_consent_is_refused() {
        let consents = ConsentRegistry::default();
        let req = ProductionConsentRequest {
            dataset_kind: ProductionDatasetKind::Face,
            private_data: false,
            consent_id: None,
        };
        assert_eq!(
            check_production_consent(&consents, &req).unwrap_err(),
            "production-consent-required:face-identity"
        );
    }

    #[test]
    fn a_job_on_a_text_dataset_needs_no_consent() {
        // The acceptance, the other way: a text job passes without any
        // consent record.
        let consents = ConsentRegistry::default();
        let req = ProductionConsentRequest {
            dataset_kind: ProductionDatasetKind::Text,
            private_data: false,
            consent_id: None,
        };
        assert!(check_production_consent(&consents, &req).unwrap().is_none());
    }

    #[test]
    fn a_job_on_a_voice_dataset_with_valid_consent_passes() {
        let mut consents = ConsentRegistry::default();
        consents
            .record(written_consent(
                "consent-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ConsentScope::VoiceCloning,
            ))
            .unwrap();
        let record = check_production_consent(
            &consents,
            &voice_request(Some("consent-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
        )
        .unwrap()
        .unwrap();
        assert_eq!(record.scope, ConsentScope::VoiceCloning);
    }

    #[test]
    fn a_revoked_consent_is_refused() {
        let mut state = ProductionConsentState::new();
        state
            .consents
            .record(written_consent(
                "consent-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ConsentScope::VoiceCloning,
            ))
            .unwrap();
        state
            .consents
            .revoke("consent-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "2026-11-28")
            .unwrap();
        // After revocation the job is refused, naming the revocation.
        let err = state
            .check_job(&voice_request(Some(
                "consent-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )))
            .unwrap_err();
        assert_eq!(
            err,
            "consent-revoked:consent-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
    }

    #[test]
    fn a_scope_mismatch_is_refused() {
        let mut state = ProductionConsentState::new();
        state
            .consents
            .record(written_consent(
                "consent-cccccccccccccccccccccccccccccccc",
                ConsentScope::FaceIdentity,
            ))
            .unwrap();
        // A voice job offers a face-identity record: scope mismatch.
        let err = state
            .check_job(&voice_request(Some(
                "consent-cccccccccccccccccccccccccccccccc",
            )))
            .unwrap_err();
        assert!(err.starts_with("consent-scope-mismatch:"), "{err}");
        assert!(err.contains("voice-cloning"));
    }

    #[test]
    fn revoking_consent_quarantines_its_outputs() {
        // The acceptance: revoking consent quarantines the outputs, in
        // tests.
        let mut state = ProductionConsentState::new();
        state
            .consents
            .record(written_consent(
                "consent-dddddddddddddddddddddddddddddddd",
                ConsentScope::VoiceCloning,
            ))
            .unwrap();
        let d1 = "1".repeat(64);
        let d2 = "2".repeat(64);
        state
            .record_output("consent-dddddddddddddddddddddddddddddddd", &d1)
            .unwrap();
        state
            .record_output("consent-dddddddddddddddddddddddddddddddd", &d2)
            .unwrap();
        // Not quarantined before revocation.
        assert!(!state.quarantine.is_quarantined(&d1));
        let n = state
            .revoke_consent_quarantines("consent-dddddddddddddddddddddddddddddddd", "2026-11-28")
            .unwrap();
        assert_eq!(n, 2);
        // Quarantined after revocation, with the date stamped.
        assert!(state.quarantine.is_quarantined(&d1));
        assert!(state.quarantine.is_quarantined(&d2));
        assert_eq!(
            state
                .quarantine
                .quarantined_for_consent("consent-dddddddddddddddddddddddddddddddd")
                .len(),
            2
        );
        let q = state
            .quarantine
            .quarantined_for_consent("consent-dddddddddddddddddddddddddddddddd")[0];
        assert_eq!(q.revoked_date, "2026-11-28");
    }

    #[test]
    fn revoking_a_consent_with_no_outputs_is_named() {
        let mut state = ProductionConsentState::new();
        state
            .consents
            .record(written_consent(
                "consent-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ConsentScope::VoiceCloning,
            ))
            .unwrap();
        let err = state
            .revoke_consent_quarantines("consent-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "2026-11-28")
            .unwrap_err();
        assert_eq!(
            err,
            "no-outputs-to-quarantine:consent-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        );
    }

    #[test]
    fn the_sensitive_tags_follow_the_dataset() {
        // The `sensitive:` tags are extended to production jobs.
        let voice = voice_request(None);
        let tags = sensitive_tags_for_job(&voice);
        assert_eq!(tags, vec![SensitiveTag::VoiceCloning]);
        assert_eq!(tags[0].as_str(), "sensitive:voice-cloning");

        let face = ProductionConsentRequest {
            dataset_kind: ProductionDatasetKind::Face,
            private_data: false,
            consent_id: None,
        };
        assert_eq!(
            sensitive_tags_for_job(&face),
            vec![SensitiveTag::FaceIdentity]
        );

        // Private data adds the trained-on-private-data tag.
        let private_voice = ProductionConsentRequest {
            dataset_kind: ProductionDatasetKind::Voice,
            private_data: true,
            consent_id: None,
        };
        assert_eq!(
            sensitive_tags_for_job(&private_voice),
            vec![
                SensitiveTag::VoiceCloning,
                SensitiveTag::TrainedOnPrivateData
            ]
        );

        // A text job carries no person tag.
        let text = ProductionConsentRequest {
            dataset_kind: ProductionDatasetKind::Text,
            private_data: false,
            consent_id: None,
        };
        assert!(sensitive_tags_for_job(&text).is_empty());
    }

    #[test]
    fn an_invalid_output_digest_is_refused() {
        let mut state = ProductionConsentState::new();
        assert_eq!(
            state
                .record_output("consent-x", "not-a-digest")
                .unwrap_err(),
            "output-digest-invalid:not-a-digest"
        );
    }
}
