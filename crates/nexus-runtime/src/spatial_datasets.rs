//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/spatial_datasets.rs
// Purpose: SPATIAL-06 (U39) — per-item license-gated manifest filter for spatial
//          training corpora (`ABC`, `DeepCAD`, `Fusion360Gallery`, `ObjaverseXL`,
//          `OpenBimIfc`) enforcing that a permissive macro-dataset license
//          (e.g. `ODC-By`) NEVER overrides restricted per-item licenses
//          (`CC-BY-NC`, `Proprietary`, `Unknown`).
// Inputs/Outputs: Untrusted dataset item manifests and pack policy -> accepted
//                 items plus structured rejection reasons (no downloads or I/O).
// Trust Boundaries: Third-party dataset metadata, URLs/hashes, PII flags,
//                   and commercial vs. research training pack policies.
// Security Controls:
//   - NIST SP 800-53 AC-3, SI-10 / OWASP LLM03 (training data supply chain).
//   - CWE-20 (strict SHA-256 hex check, duplicate IDs), CWE-400 (item and byte
//     caps).
//   - License compliance: blocks NC/proprietary/unknown items from commercial
//     packs and requires explicit PII stripping on architectural/BIM items.
// Dependencies: `serde`, `thiserror` (zero new crates).
// =============================================================================

//! License-gated spatial dataset manifest filtering (`SPATIAL-06`, `U39`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Source corpus family tracked by `U39` (`NEXUS-SPATIAL-MODEL-ARCHITECTURE-AND-GAMEDEV-PLAN.md` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpatialCorpusId {
    AbcDataset,
    DeepCad,
    Fusion360Gallery,
    ObjaverseXl,
    OpenBimIfc,
}

/// License label carried at either macro-dataset or individual object level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetItemLicense {
    Cc0,
    CcBy,
    Mit,
    Apache2,
    OdcBy,
    CcByNc,
    Proprietary,
    Unknown,
}

impl DatasetItemLicense {
    /// Returns `true` only for licenses permitting commercial model training and redistribution.
    pub fn is_commercial_ok(self) -> bool {
        matches!(
            self,
            Self::Cc0 | Self::CcBy | Self::Mit | Self::Apache2 | Self::OdcBy
        )
    }
}

/// Single dataset artifact entry evaluated before training pack inclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpatialDatasetItem {
    pub item_id: String,
    pub corpus: SpatialCorpusId,
    pub format: String,
    pub macro_license: DatasetItemLicense,
    pub item_license: DatasetItemLicense,
    pub pii_stripped: bool,
    pub content_sha256: String,
    pub byte_size: u64,
}

/// Governance policy for building a spatial training pack (`Spatial-LoRA`, `SPATIAL-07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrainingPackPolicy {
    pub commercial_use: bool,
    pub require_pii_stripped: bool,
    pub allow_unknown_item_license: bool,
    pub max_items: usize,
    pub max_total_bytes: u64,
}

/// Rejected item entry with deterministic machine-readable reason code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RejectedDatasetItem {
    pub item_id: String,
    pub reason: &'static str,
}

/// Result of filtering a candidate batch into a compliant training pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FilteredTrainingPack {
    pub accepted: Vec<SpatialDatasetItem>,
    pub rejected: Vec<RejectedDatasetItem>,
    pub total_accepted_bytes: u64,
}

/// Top-level policy configuration error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpatialDatasetError {
    #[error("max_items and max_total_bytes must be non-zero")]
    InvalidPolicyLimits,
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Filters candidate spatial dataset items fail-closed according to per-item license and PII policy.
pub fn filter_spatial_training_pack(
    items: &[SpatialDatasetItem],
    policy: TrainingPackPolicy,
) -> Result<FilteredTrainingPack, SpatialDatasetError> {
    if policy.max_items == 0 || policy.max_total_bytes == 0 {
        return Err(SpatialDatasetError::InvalidPolicyLimits);
    }

    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut total_bytes = 0u64;

    for item in items {
        if item.item_id.trim().is_empty() || !seen_ids.insert(item.item_id.as_str()) {
            rejected.push(RejectedDatasetItem {
                item_id: item.item_id.clone(),
                reason: "DUPLICATE_OR_EMPTY_ID",
            });
            continue;
        }
        if !is_lower_hex_sha256(&item.content_sha256) {
            rejected.push(RejectedDatasetItem {
                item_id: item.item_id.clone(),
                reason: "INVALID_SHA256",
            });
            continue;
        }
        // SECURITY: per-item license is ALWAYS authoritative; a permissive macro_license
        // (e.g. Objaverse-XL ODC-By) never overrides NC, proprietary, or unknown items.
        match item.item_license {
            DatasetItemLicense::Proprietary => {
                rejected.push(RejectedDatasetItem {
                    item_id: item.item_id.clone(),
                    reason: "PROPRIETARY_ITEM",
                });
                continue;
            }
            DatasetItemLicense::CcByNc if policy.commercial_use => {
                rejected.push(RejectedDatasetItem {
                    item_id: item.item_id.clone(),
                    reason: "NON_COMMERCIAL_ITEM",
                });
                continue;
            }
            DatasetItemLicense::Unknown if !policy.allow_unknown_item_license => {
                rejected.push(RejectedDatasetItem {
                    item_id: item.item_id.clone(),
                    reason: "UNKNOWN_ITEM_LICENSE",
                });
                continue;
            }
            _ => {}
        }
        if policy.commercial_use && !item.item_license.is_commercial_ok() {
            rejected.push(RejectedDatasetItem {
                item_id: item.item_id.clone(),
                reason: "COMMERCIAL_LICENSE_REQUIRED",
            });
            continue;
        }
        if policy.require_pii_stripped && !item.pii_stripped {
            rejected.push(RejectedDatasetItem {
                item_id: item.item_id.clone(),
                reason: "PII_NOT_STRIPPED",
            });
            continue;
        }
        if accepted.len() >= policy.max_items {
            rejected.push(RejectedDatasetItem {
                item_id: item.item_id.clone(),
                reason: "ITEM_CAP_EXCEEDED",
            });
            continue;
        }
        let next_total = match total_bytes.checked_add(item.byte_size) {
            Some(v) if v <= policy.max_total_bytes => v,
            _ => {
                rejected.push(RejectedDatasetItem {
                    item_id: item.item_id.clone(),
                    reason: "BYTE_CAP_EXCEEDED",
                });
                continue;
            }
        };
        total_bytes = next_total;
        accepted.push(item.clone());
    }

    Ok(FilteredTrainingPack {
        accepted,
        rejected,
        total_accepted_bytes: total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_item(
        id: &str,
        corpus: SpatialCorpusId,
        macro_l: DatasetItemLicense,
        item_l: DatasetItemLicense,
        pii: bool,
    ) -> SpatialDatasetItem {
        SpatialDatasetItem {
            item_id: id.to_string(),
            corpus,
            format: "step".to_string(),
            macro_license: macro_l,
            item_license: item_l,
            pii_stripped: pii,
            content_sha256: "a".repeat(64),
            byte_size: 1024,
        }
    }

    #[test]
    fn commercial_pack_enforces_per_item_license_and_pii_gate() {
        let items = vec![
            mk_item(
                "ok-abc",
                SpatialCorpusId::AbcDataset,
                DatasetItemLicense::OdcBy,
                DatasetItemLicense::CcBy,
                true,
            ),
            mk_item(
                "nc-obj",
                SpatialCorpusId::ObjaverseXl,
                DatasetItemLicense::OdcBy,
                DatasetItemLicense::CcByNc,
                true,
            ),
            mk_item(
                "unk-fusion",
                SpatialCorpusId::Fusion360Gallery,
                DatasetItemLicense::OdcBy,
                DatasetItemLicense::Unknown,
                true,
            ),
            mk_item(
                "pii-bim",
                SpatialCorpusId::OpenBimIfc,
                DatasetItemLicense::Cc0,
                DatasetItemLicense::Cc0,
                false,
            ),
            mk_item(
                "ok-abc",
                SpatialCorpusId::AbcDataset,
                DatasetItemLicense::OdcBy,
                DatasetItemLicense::CcBy,
                true,
            ),
        ];
        let policy = TrainingPackPolicy {
            commercial_use: true,
            require_pii_stripped: true,
            allow_unknown_item_license: false,
            max_items: 10,
            max_total_bytes: 10_000,
        };
        let out = filter_spatial_training_pack(&items, policy).unwrap();
        assert_eq!(out.accepted.len(), 1);
        assert_eq!(out.accepted[0].item_id, "ok-abc");
        assert_eq!(out.total_accepted_bytes, 1024);
        let reasons: Vec<&str> = out.rejected.iter().map(|r| r.reason).collect();
        assert_eq!(
            reasons,
            vec![
                "NON_COMMERCIAL_ITEM",
                "UNKNOWN_ITEM_LICENSE",
                "PII_NOT_STRIPPED",
                "DUPLICATE_OR_EMPTY_ID"
            ]
        );
    }

    #[test]
    fn rejects_invalid_sha256_and_zero_caps() {
        let mut bad = mk_item(
            "bad-hash",
            SpatialCorpusId::DeepCad,
            DatasetItemLicense::Mit,
            DatasetItemLicense::Mit,
            true,
        );
        bad.content_sha256 = "not-sha256".to_string();
        let zero = TrainingPackPolicy {
            commercial_use: true,
            require_pii_stripped: true,
            allow_unknown_item_license: false,
            max_items: 0,
            max_total_bytes: 100,
        };
        assert_eq!(
            filter_spatial_training_pack(&[bad.clone()], zero),
            Err(SpatialDatasetError::InvalidPolicyLimits)
        );
        let ok_pol = TrainingPackPolicy {
            max_items: 5,
            ..zero
        };
        let res = filter_spatial_training_pack(&[bad], ok_pol).unwrap();
        assert!(res.accepted.is_empty());
        assert_eq!(res.rejected[0].reason, "INVALID_SHA256");
    }
}
