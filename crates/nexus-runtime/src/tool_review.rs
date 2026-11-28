// =============================================================================
// File: crates/nexus-runtime/src/tool_review.rs
// @security CWE-494 / CWE-1395 / NIST SP 800-53 SA-12 / CM-7: pinned tool supply-chain and licence review gate.
// Purpose: Review of each production tool under `UNX-SEC-06` (`UNX-SEC-19`,
//          P9): the licence table, advisories, pins with hashes, telemetry,
//          the installer, and the copyleft separation; one recorded review
//          per tool before it is offered.
// Inputs:  A production tool's id, version and licence, and the advisory
//          status of its known findings.
// Outputs: The recorded `ToolReview`, the offer gate, and the licence named
//          before install.
// Trust boundary: A tool the user installs is untrusted until reviewed. A
//          tool is offered only after one recorded review, with the
//          version checked against the reviewed pin and its lockfile hashes
//          (`UNX-SR-15`); copyleft tools are offered only as separate
//          user-installed connections, never bundled, with the licence
//          named before install (`UNX-D13`).
// Security controls:
//   - UNX-SEC-19 / UNX-D13: one recorded review per tool before it is
//     offered. AutoAWQ and torchtune are not used. Copyleft tools (AGPL,
//     GPL) are offered only as separate user-installed connections, never
//     bundled, with the licence named before install.
//   - UNX-SR-15: pins carry hashes; installers that pipe a remote script
//     into a shell are never used.
//   - LLaMA-Factory is offered only at 0.9.4 or later and only after the
//     status of GHSA-xj56-p8mm-qmxj is confirmed (page 08, section 7).
// Dependencies: `serde`, `std::collections`.
// =============================================================================

//! `UNX-SEC-19`: the review of each production tool - the licence table,
//! advisories, pins with hashes, telemetry, the installer and the
//! copyleft separation, recorded once per tool before it is offered.
//!
//! The `UNX-SEC-19` row names the licence of every production tool and
//! fixes the offer rules: AutoAWQ and torchtune are not used, copyleft
//! tools are offered only as separate user-installed connections (never
//! bundled) with the licence named before install, and LLaMA-Factory is
//! offered only at 0.9.4 or later and only after the status of
//! `GHSA-xj56-p8mm-qmxj` is confirmed. This module records one review per
//! tool and gates the offer on it.

use serde::{Deserialize, Serialize};

/// The licences in the `UNX-SEC-19` table. The string form is the SPDX id
/// the record carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolLicence {
    /// `unsloth_zoo`: LGPL 3.0 or later.
    #[serde(rename = "LGPL-3.0-or-later", alias = "Lgpl30OrLater")]
    Lgpl30OrLater,
    /// `Unsloth Studio`, `OneTrainer`: AGPL 3.0.
    #[serde(rename = "AGPL-3.0", alias = "Agpl30")]
    Agpl30,
    /// `SimpleTuner`: AGPL 3.0 or later.
    #[serde(rename = "AGPL-3.0-or-later", alias = "Agpl30OrLater")]
    Agpl30OrLater,
    /// `Piper`: GPL 3.0 or later.
    #[serde(rename = "GPL-3.0-or-later", alias = "Gpl30OrLater")]
    Gpl30OrLater,
    /// `mergekit`: LGPL 3.0 only.
    #[serde(rename = "LGPL-3.0-only", alias = "Lgpl30Only")]
    Lgpl30Only,
    /// Permissive tools (`nexus-ollama`, `unsloth`, `trl`): Apache 2.0.
    /// Added by real-run W5 - without it a permissive pinned tool could
    /// never have a recorded review, so the review gate would block it.
    #[serde(rename = "Apache-2.0", alias = "Apache20")]
    Apache20,
    /// Permissive: MIT.
    #[serde(rename = "MIT", alias = "Mit")]
    Mit,
}

impl ToolLicence {
    /// The SPDX id the record carries.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lgpl30OrLater => "LGPL-3.0-or-later",
            Self::Agpl30 => "AGPL-3.0",
            Self::Agpl30OrLater => "AGPL-3.0-or-later",
            Self::Gpl30OrLater => "GPL-3.0-or-later",
            Self::Lgpl30Only => "LGPL-3.0-only",
            Self::Apache20 => "Apache-2.0",
            Self::Mit => "MIT",
        }
    }

    /// True for a strict copyleft licence (AGPL, GPL): offered only as a
    /// separate user-installed connection, never bundled (`UNX-D13`).
    /// LGPL is weak copyleft and may be bundled.
    pub fn is_copyleft(self) -> bool {
        matches!(
            self,
            Self::Agpl30 | Self::Agpl30OrLater | Self::Gpl30OrLater
        )
    }
}

/// The status of a known advisory for one tool (`UNX-SEC-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisoryStatus {
    /// The advisory is fixed at the pinned version (named fixed version).
    ConfirmedFixed,
    /// The advisory has no fixed version on record; a decision is needed.
    ConfirmedUnfixed,
    /// The advisory was never queried; the tool is not offered until it is.
    NotQueried,
    /// The advisory is cleared for this pin by a recorded decision.
    ConfirmedClear,
}

impl AdvisoryStatus {
    /// The stable string the record carries.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ConfirmedFixed => "confirmed-fixed",
            Self::ConfirmedUnfixed => "confirmed-unfixed",
            Self::NotQueried => "not-queried",
            Self::ConfirmedClear => "confirmed-clear",
        }
    }
}

fn deserialize_advisories<'de, D>(
    deserializer: D,
) -> Result<Vec<(String, AdvisoryStatus)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum AdvisoryEntry {
        Tuple((String, AdvisoryStatus)),
        Map { id: String, status: AdvisoryStatus },
    }
    let items: Vec<AdvisoryEntry> = Vec::deserialize(deserializer)?;
    Ok(items
        .into_iter()
        .map(|item| match item {
            AdvisoryEntry::Tuple(pair) => pair,
            AdvisoryEntry::Map { id, status } => (id, status),
        })
        .collect())
}

/// One recorded review of one production tool (`UNX-SEC-19`). A tool is
/// offered only after one of these exists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolReview {
    /// The tool id.
    pub tool_id: String,
    /// The reviewed, pinned version.
    pub version: String,
    /// The licence the tool is reviewed under.
    pub licence: ToolLicence,
    /// Whether the tool's telemetry is switched off (`UNX-SR-24`).
    pub telemetry_off: bool,
    /// Whether the installer is a pinned install with hashes and never
    /// pipes a remote script into a shell (`UNX-SR-15`).
    pub installer_pinned: bool,
    /// The connection mode the review authorizes: `user-installed-isolated`
    /// or `bundled-permissive-native`. Copyleft tools are authorized only
    /// as `user-installed-isolated` (never bundled).
    pub connection_mode: String,
    /// The advisory ids reviewed, with their status.
    #[serde(deserialize_with = "deserialize_advisories")]
    pub advisories: Vec<(String, AdvisoryStatus)>,
    /// The lockfile hashes the pin is checked against (`UNX-SR-15`);
    /// at least one is required for a pin.
    pub lockfile_hashes: Vec<String>,
}

impl ToolReview {
    /// Validates one review. A copyleft tool may not be bundled; a pin
    /// needs at least one lockfile hash.
    pub fn validate(&self) -> Result<(), String> {
        if self.tool_id.is_empty() {
            return Err("tool-review-id-required".to_string());
        }
        if self.version.is_empty() {
            return Err(format!("tool-review-version-required:{}", self.tool_id));
        }
        if self.connection_mode.is_empty() {
            return Err(format!("tool-review-mode-required:{}", self.tool_id));
        }
        // Copyleft tools are offered only as separate user-installed
        // connections, never bundled (`UNX-D13`).
        if self.licence.is_copyleft() && self.connection_mode != "user-installed-isolated" {
            return Err(format!(
                "copyleft-not-bundled:{} is {} and may only be user-installed-isolated",
                self.tool_id,
                self.licence.as_str()
            ));
        }
        // SECURITY: the review must actually record the two properties the rules require (real-run W5 finding
        // W5-F10). A review that says telemetry is on, or that the installer is not a pinned install, is a review
        // that FAILED, and a failed review must not make the tool offerable (UNX-SR-24, UNX-SR-15; CWE-1357).
        if !self.telemetry_off {
            return Err(format!("tool-review-telemetry-on:{}", self.tool_id));
        }
        if !self.installer_pinned {
            return Err(format!("tool-review-installer-not-pinned:{}", self.tool_id));
        }
        if self.lockfile_hashes.is_empty() {
            return Err(format!("tool-review-pin-needs-hash:{}", self.tool_id));
        }
        for h in &self.lockfile_hashes {
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("tool-review-hash-invalid:{}", h));
            }
        }
        Ok(())
    }

    /// The licence named before install (`UNX-D13`): the SPDX id plus the
    /// copyleft note when it applies.
    pub fn licence_before_install(&self) -> String {
        if self.licence.is_copyleft() {
            format!(
                "{} (copyleft: offered only as a separate user-installed connection, never bundled)",
                self.licence.as_str()
            )
        } else {
            self.licence.as_str().to_string()
        }
    }

    /// The advisory status of one advisory id, if reviewed.
    pub fn advisory_status(&self, advisory_id: &str) -> Option<AdvisoryStatus> {
        self.advisories
            .iter()
            .find(|(id, _)| id == advisory_id)
            .map(|(_, s)| *s)
    }
}

/// The advisory that gates LLaMA-Factory (`UNX-SEC-19`):
/// `GHSA-xj56-p8mm-qmxj` (CVE-2025-53002) - code injection through
/// improper `vhead_file` safeguards; the record gives last affected 0.9.3
/// and no fixed version.
pub const LLAMA_FACTORY_GATE_ADVISORY: &str = "GHSA-xj56-p8mm-qmxj";

/// The minimum LLaMA-Factory version offered (`UNX-SEC-19`): 0.9.4, the
/// version GHSA-527m-2xhr-j27g (CVE-2025-61784) is fixed at.
pub const LLAMA_FACTORY_MIN_VERSION: &str = "0.9.4";

/// Parses a dotted version into a numeric tuple for comparison.
fn parse_version(v: &str) -> Result<(u64, u64, u64), String> {
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("version-invalid:{v}"));
    }
    let mut nums = Vec::with_capacity(3);
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("version-invalid:{v}"));
        }
        nums.push(
            p.parse::<u64>()
                .map_err(|_| format!("version-invalid:{v}"))?,
        );
    }
    Ok((nums[0], nums[1], nums[2]))
}

/// The LLaMA-Factory offer gate (`UNX-SEC-19`): offered only at 0.9.4 or
/// later **and** only after the status of GHSA-xj56-p8mm-qmxj is
/// confirmed. Returns the reason when the tool is not offered.
pub fn llama_factory_offered(review: &ToolReview) -> Result<(), String> {
    let min = parse_version(LLAMA_FACTORY_MIN_VERSION).map_err(|e| e.to_string())?;
    let (major, minor, patch) = parse_version(&review.version)?;
    if (major, minor, patch) < min {
        return Err(format!(
            "llama-factory-version-below-0.9.4:{}",
            review.version
        ));
    }
    // The advisory must be confirmed (cleared by a recorded decision);
    // `not-queried` and `confirmed-unfixed` both refuse the offer.
    match review.advisory_status(LLAMA_FACTORY_GATE_ADVISORY) {
        Some(AdvisoryStatus::ConfirmedClear) | Some(AdvisoryStatus::ConfirmedFixed) => Ok(()),
        Some(AdvisoryStatus::ConfirmedUnfixed) => Err(format!(
            "llama-factory-advisory-unfixed:{LLAMA_FACTORY_GATE_ADVISORY}"
        )),
        Some(AdvisoryStatus::NotQueried) => Err(format!(
            "llama-factory-advisory-not-queried:{LLAMA_FACTORY_GATE_ADVISORY}"
        )),
        None => Err(format!(
            "llama-factory-advisory-unreviewed:{LLAMA_FACTORY_GATE_ADVISORY}"
        )),
    }
}

/// The tools that are never used (`UNX-SEC-19`).
pub const NOT_USED_TOOLS: &[&str] = &["autoawq", "torchtune"];

/// True when a tool id is one of the not-used tools.
pub fn is_not_used(tool_id: &str) -> bool {
    NOT_USED_TOOLS.iter().any(|t| *t == tool_id)
}

/// The recorded reviews, one per tool (`UNX-SEC-19`).
#[derive(Debug, Clone, Default)]
pub struct ToolReviewRegistry {
    reviews: Vec<ToolReview>,
}

impl ToolReviewRegistry {
    /// Records one review after validation; a duplicate tool id is
    /// refused (one review per tool).
    pub fn record_review(&mut self, review: ToolReview) -> Result<(), String> {
        review.validate()?;
        if self.reviews.iter().any(|r| r.tool_id == review.tool_id) {
            return Err(format!("tool-review-duplicate:{}", review.tool_id));
        }
        self.reviews.push(review);
        Ok(())
    }

    /// The stored reviews.
    pub fn reviews(&self) -> &[ToolReview] {
        &self.reviews
    }

    /// The recorded review for one tool, if any.
    pub fn review_for(&self, tool_id: &str) -> Option<&ToolReview> {
        self.reviews.iter().find(|r| r.tool_id == tool_id)
    }

    /// Whether a tool may be offered: one recorded review exists, the tool
    /// is not a not-used tool, and (for LLaMA-Factory) the offer gate
    /// passes.
    pub fn is_offered(&self, tool_id: &str) -> Result<bool, String> {
        if is_not_used(tool_id) {
            return Err(format!("tool-not-used:{tool_id}"));
        }
        let Some(review) = self.review_for(tool_id) else {
            return Err(format!("tool-unreviewed:{tool_id}"));
        };
        if tool_id == "llama-factory" {
            llama_factory_offered(review)?;
        }
        Ok(true)
    }

    /// The licence named before install for one tool (`UNX-D13`).
    pub fn licence_before_install(&self, tool_id: &str) -> Result<String, String> {
        let review = self
            .review_for(tool_id)
            .ok_or_else(|| format!("tool-unreviewed:{tool_id}"))?;
        Ok(review.licence_before_install())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(seed: char) -> String {
        (seed.to_string() + "0")
            .repeat(32)
            .chars()
            .take(64)
            .collect()
    }

    fn copyleft_review(tool_id: &str, licence: ToolLicence) -> ToolReview {
        ToolReview {
            tool_id: tool_id.to_string(),
            version: "1.0.0".to_string(),
            licence,
            telemetry_off: true,
            installer_pinned: true,
            connection_mode: "user-installed-isolated".to_string(),
            advisories: vec![],
            lockfile_hashes: vec![hash('a')],
        }
    }

    #[test]
    fn a_tool_is_not_offered_before_one_recorded_review() {
        // The acceptance, one way: one recorded review per tool before it
        // is offered.
        let registry = ToolReviewRegistry::default();
        assert_eq!(
            registry.is_offered("trl").unwrap_err(),
            "tool-unreviewed:trl"
        );
        assert_eq!(
            registry.licence_before_install("trl").unwrap_err(),
            "tool-unreviewed:trl"
        );
    }

    #[test]
    fn a_recorded_review_allows_the_offer() {
        let mut registry = ToolReviewRegistry::default();
        let mut review = copyleft_review("one-trainer", ToolLicence::Agpl30);
        review.licence = ToolLicence::Agpl30;
        registry.record_review(review).unwrap();
        assert!(registry.is_offered("one-trainer").unwrap());
        // The licence is named before install.
        let licence = registry.licence_before_install("one-trainer").unwrap();
        assert!(licence.contains("AGPL-3.0"));
        assert!(licence.contains("copyleft"));
        assert!(licence.contains("never bundled"));
    }

    #[test]
    fn a_copyleft_tool_is_never_bundled() {
        // Copyleft tools are offered only as separate user-installed
        // connections, never bundled (`UNX-D13`).
        let mut bundled = copyleft_review("simple-tuner", ToolLicence::Agpl30OrLater);
        bundled.connection_mode = "bundled-permissive-native".to_string();
        let err = ToolReviewRegistry::default()
            .record_review(bundled)
            .unwrap_err();
        assert!(err.starts_with("copyleft-not-bundled:"), "{err}");
    }

    #[test]
    fn a_pin_needs_a_lockfile_hash() {
        let mut review = copyleft_review("mergekit", ToolLicence::Lgpl30Only);
        review.lockfile_hashes.clear();
        let err = ToolReviewRegistry::default()
            .record_review(review)
            .unwrap_err();
        assert_eq!(err, "tool-review-pin-needs-hash:mergekit");
    }

    #[test]
    fn a_not_used_tool_is_refused() {
        // AutoAWQ and torchtune are not used.
        for tool in ["autoawq", "torchtune"] {
            assert!(is_not_used(tool));
            assert_eq!(
                ToolReviewRegistry::default().is_offered(tool).unwrap_err(),
                format!("tool-not-used:{tool}")
            );
        }
    }

    #[test]
    fn a_duplicate_review_is_refused() {
        let mut registry = ToolReviewRegistry::default();
        registry
            .record_review(copyleft_review("pipe", ToolLicence::Gpl30OrLater))
            .unwrap();
        let err = registry
            .record_review(copyleft_review("pipe", ToolLicence::Gpl30OrLater))
            .unwrap_err();
        assert_eq!(err, "tool-review-duplicate:pipe");
    }

    #[test]
    fn llama_factory_needs_version_and_advisory() {
        // The acceptance: LLaMA-Factory is offered only at 0.9.4 or later
        // and only after GHSA-xj56-p8mm-qmxj is confirmed.
        let mut too_old = copyleft_review("llama-factory", ToolLicence::Agpl30OrLater);
        too_old.version = "0.9.3".to_string();
        too_old.advisories = vec![(
            LLAMA_FACTORY_GATE_ADVISORY.to_string(),
            AdvisoryStatus::ConfirmedClear,
        )];
        assert!(llama_factory_offered(&too_old).is_err());

        // 0.9.4 but the advisory is not queried: refused.
        let mut unqueried = copyleft_review("llama-factory", ToolLicence::Agpl30OrLater);
        unqueried.version = LLAMA_FACTORY_MIN_VERSION.to_string();
        unqueried.advisories = vec![(
            LLAMA_FACTORY_GATE_ADVISORY.to_string(),
            AdvisoryStatus::NotQueried,
        )];
        assert_eq!(
            llama_factory_offered(&unqueried).unwrap_err(),
            format!("llama-factory-advisory-not-queried:{LLAMA_FACTORY_GATE_ADVISORY}")
        );

        // 0.9.4 and the advisory confirmed clear: offered.
        let mut cleared = copyleft_review("llama-factory", ToolLicence::Agpl30OrLater);
        cleared.version = LLAMA_FACTORY_MIN_VERSION.to_string();
        cleared.advisories = vec![(
            LLAMA_FACTORY_GATE_ADVISORY.to_string(),
            AdvisoryStatus::ConfirmedClear,
        )];
        assert!(llama_factory_offered(&cleared).is_ok());

        // 0.9.4 but the advisory is confirmed unfixed: refused.
        let mut unfixed = copyleft_review("llama-factory", ToolLicence::Agpl30OrLater);
        unfixed.version = LLAMA_FACTORY_MIN_VERSION.to_string();
        unfixed.advisories = vec![(
            LLAMA_FACTORY_GATE_ADVISORY.to_string(),
            AdvisoryStatus::ConfirmedUnfixed,
        )];
        assert!(llama_factory_offered(&unfixed).is_err());
    }

    #[test]
    fn the_registry_gates_llama_factory() {
        let mut registry = ToolReviewRegistry::default();
        let mut review = copyleft_review("llama-factory", ToolLicence::Agpl30OrLater);
        review.version = "0.9.4".to_string();
        review.advisories = vec![];
        registry.record_review(review).unwrap();
        // No advisory review: the gate refuses the offer.
        assert_eq!(
            registry.is_offered("llama-factory").unwrap_err(),
            format!("llama-factory-advisory-unreviewed:{LLAMA_FACTORY_GATE_ADVISORY}")
        );
    }

    // ---- regression test for real-run W5 finding W5-F10 ----

    #[test]
    fn a_review_with_telemetry_on_or_an_unpinned_installer_is_refused() {
        let mut registry = ToolReviewRegistry::default();
        let mut bad = copyleft_review("trl", ToolLicence::Lgpl30Only);
        bad.telemetry_off = false;
        assert_eq!(
            registry.record_review(bad).unwrap_err(),
            "tool-review-telemetry-on:trl"
        );
        let mut bad = copyleft_review("trl", ToolLicence::Lgpl30Only);
        bad.installer_pinned = false;
        assert_eq!(
            registry.record_review(bad).unwrap_err(),
            "tool-review-installer-not-pinned:trl"
        );
        assert!(
            registry.is_offered("trl").is_err(),
            "a refused review leaves the tool unreviewed"
        );
        registry
            .record_review(copyleft_review("trl", ToolLicence::Lgpl30Only))
            .unwrap();
        assert!(registry.is_offered("trl").unwrap());
    }
}
