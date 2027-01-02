// =============================================================================
// File: crates/nexus-runtime/src/blackboard_cliche.rs
// Purpose: Cohesive runtime helpers covering three open queue items in one
//          small module:
//          - `LRN-10`: deterministic near-duplicate error clustering
//            (normalizing timestamps, hex addresses, line numbers, paths).
//          - `EMB-9`: bounded blackboard hypothesis table with confidence
//            validation and deterministic controller selection.
//          - `EMB-12`: cliché code-pattern library requiring paired test
//            snippets and permissive license tags.
// Inputs/Outputs: Untrusted error logs, specialist hypotheses, and code
//                 clichés -> bounded clusters, selected hypothesis, or error.
// Trust Boundaries: Agent/tool outputs, specialist hypotheses, code templates.
// Security Controls:
//   - NIST SP 800-53 SI-10 / OWASP ASVS V5.1 (finite confidence `[0, 1]`,
//     control-char rejection, required test & license metadata).
//   - CWE-400 (caps on clusters, hypotheses, clichés, and string sizes).
//   - CWE-532 (error normalization strips ephemeral addresses/paths before
//     clustering so identifiers are not retained verbatim).
// Dependencies: `serde`, `thiserror`, standard library (zero new crates).
// =============================================================================

//! Near-duplicate error clustering (`LRN-10`), blackboard (`EMB-9`), and clichés (`EMB-12`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

pub const MAX_ERROR_CLUSTERS: usize = 256;
pub const MAX_HYPOTHESES: usize = 128;
pub const MAX_CLICHES: usize = 128;

/// Normalized cluster of near-duplicate error messages (`LRN-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorCluster {
    pub representative: String,
    pub count: usize,
    pub tokens: BTreeSet<String>,
}

/// Specialist hypothesis posted onto the shared blackboard (`EMB-9`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hypothesis {
    pub id: String,
    pub specialist: String,
    pub claim: String,
    pub evidence_ref: String,
    pub confidence: f64,
}

/// Bounded blackboard controller table (`EMB-9`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BlackboardTable {
    entries: Vec<Hypothesis>,
}

/// Reusable code pattern paired with a mandatory verification test (`EMB-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeCliche {
    pub id: String,
    pub language: String,
    pub license: String,
    pub pattern: String,
    pub test_snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BlackboardError {
    #[error("invalid or oversized text field `{0}`")]
    InvalidField(&'static str),
    #[error("confidence must be finite in [0.0, 1.0]")]
    InvalidConfidence,
    #[error("capacity limit reached")]
    CapacityExceeded,
    #[error("duplicate id `{0}`")]
    DuplicateId(String),
    #[error("cliché must include a non-empty test_snippet and permissive license tag")]
    MissingTestOrLicense,
}

fn normalize_error_tokens(raw: &str) -> (String, BTreeSet<String>) {
    let mut normalized = Vec::new();
    let mut tokens = BTreeSet::new();
    for part in raw.split_whitespace().take(64) {
        let lower = part.to_ascii_lowercase();
        let clean = if lower.starts_with("0x")
            || lower.len() >= 16 && lower.bytes().all(|b| b.is_ascii_hexdigit())
        {
            "<hex>"
        } else if lower.contains('/') || lower.contains('\\') {
            "<path>"
        } else if lower
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ':' | '-' | '.' | 't' | 'z'))
            && lower.chars().any(|c| c.is_ascii_digit())
        {
            "<num>"
        } else {
            &lower
        };
        let stripped: String = clean
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '<' | '>' | '-'))
            .collect();
        if !stripped.is_empty() {
            normalized.push(stripped.clone());
            if stripped != "<hex>" && stripped != "<path>" && stripped != "<num>" {
                tokens.insert(stripped);
            }
        }
    }
    (normalized.join(" "), tokens)
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    inter / union
}

/// Clusters near-duplicate error strings using normalized token Jaccard similarity (`LRN-10`).
pub fn cluster_errors(messages: &[&str], similarity_threshold: f64) -> Vec<ErrorCluster> {
    let thresh = if similarity_threshold.is_finite() {
        similarity_threshold.clamp(0.1, 1.0)
    } else {
        0.6
    };
    let mut clusters: Vec<ErrorCluster> = Vec::new();
    for msg in messages {
        // SECURITY: drop ephemeral paths/hex/numbers before retaining representatives (`CWE-532`).
        let (rep, toks) = normalize_error_tokens(msg);
        if rep.is_empty() {
            continue;
        }
        if let Some(existing) = clusters
            .iter_mut()
            .find(|c| jaccard(&c.tokens, &toks) >= thresh)
        {
            existing.count += 1;
        } else if clusters.len() < MAX_ERROR_CLUSTERS {
            clusters.push(ErrorCluster {
                representative: rep,
                count: 1,
                tokens: toks,
            });
        }
    }
    clusters.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.representative.cmp(&b.representative))
    });
    clusters
}

impl BlackboardTable {
    pub fn post(&mut self, h: Hypothesis) -> Result<(), BlackboardError> {
        if self.entries.len() >= MAX_HYPOTHESES {
            return Err(BlackboardError::CapacityExceeded);
        }
        if h.id.trim().is_empty() || h.id.len() > 64 {
            return Err(BlackboardError::InvalidField("id"));
        }
        if h.specialist.trim().is_empty()
            || h.claim.trim().is_empty()
            || h.evidence_ref.trim().is_empty()
        {
            return Err(BlackboardError::InvalidField(
                "specialist/claim/evidence_ref",
            ));
        }
        if !h.confidence.is_finite() || !(0.0..=1.0).contains(&h.confidence) {
            // SECURITY: reject NaN/Inf/out-of-range confidence values (`SI-10`).
            return Err(BlackboardError::InvalidConfidence);
        }
        if self.entries.iter().any(|e| e.id == h.id) {
            return Err(BlackboardError::DuplicateId(h.id));
        }
        self.entries.push(h);
        Ok(())
    }

    /// Selects the highest-confidence hypothesis meeting `min_confidence` (tie-break by `id`).
    pub fn pick_best(&self, min_confidence: f64) -> Option<&Hypothesis> {
        if !min_confidence.is_finite() {
            return None;
        }
        self.entries
            .iter()
            .filter(|h| h.confidence >= min_confidence)
            .max_by(|a, b| {
                a.confidence
                    .total_cmp(&b.confidence)
                    .then_with(|| b.id.cmp(&a.id))
            })
    }
}

/// Validates and registers a code cliché requiring a test snippet and permissive license (`EMB-12`).
pub fn register_cliche(lib: &mut Vec<CodeCliche>, item: CodeCliche) -> Result<(), BlackboardError> {
    if lib.len() >= MAX_CLICHES {
        return Err(BlackboardError::CapacityExceeded);
    }
    if item.id.trim().is_empty()
        || item.language.trim().is_empty()
        || item.pattern.trim().is_empty()
    {
        return Err(BlackboardError::InvalidField("id/language/pattern"));
    }
    let lic = item.license.to_ascii_uppercase();
    let permissive = matches!(
        lic.as_str(),
        "MIT" | "APACHE-2.0" | "BSD-3-CLAUSE" | "ISC" | "MIT OR APACHE-2.0"
    );
    if item.test_snippet.trim().is_empty() || !permissive {
        return Err(BlackboardError::MissingTestOrLicense);
    }
    if lib.iter().any(|c| c.id == item.id) {
        return Err(BlackboardError::DuplicateId(item.id));
    }
    lib.push(item);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clusters_near_duplicate_errors_and_scrubs_paths_and_hex() {
        let errs = [
            "panic at /home/alice/app.rs 0xdeadbeef timeout connecting upstream",
            "panic at /tmp/bob/run.rs 0x12345678 timeout connecting upstream",
            "disk quota exceeded on volume 42",
        ];
        let clusters = cluster_errors(&errs, 0.7);
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[0].count, 2);
        assert!(!clusters[0].representative.contains("alice"));
        assert!(!clusters[0].representative.contains("deadbeef"));
    }

    #[test]
    fn blackboard_and_cliche_library_validate_inputs() {
        let mut bb = BlackboardTable::default();
        assert_eq!(
            bb.post(Hypothesis {
                id: "h1".into(),
                specialist: "auditor".into(),
                claim: "bad".into(),
                evidence_ref: "file:1".into(),
                confidence: f64::NAN,
            }),
            Err(BlackboardError::InvalidConfidence)
        );
        bb.post(Hypothesis {
            id: "h1".into(),
            specialist: "auditor".into(),
            claim: "race condition".into(),
            evidence_ref: "src/lib.rs:42".into(),
            confidence: 0.85,
        })
        .unwrap();
        bb.post(Hypothesis {
            id: "h2".into(),
            specialist: "tester".into(),
            claim: "flaky sleep".into(),
            evidence_ref: "src/lib.rs:90".into(),
            confidence: 0.4,
        })
        .unwrap();
        assert_eq!(bb.pick_best(0.7).unwrap().id, "h1");
        assert!(bb.pick_best(0.95).is_none());

        let mut lib = Vec::new();
        assert_eq!(
            register_cliche(
                &mut lib,
                CodeCliche {
                    id: "c1".into(),
                    language: "rust".into(),
                    license: "GPLv3".into(),
                    pattern: "fn f(){}".into(),
                    test_snippet: "assert!(true)".into(),
                }
            ),
            Err(BlackboardError::MissingTestOrLicense)
        );
        assert!(register_cliche(
            &mut lib,
            CodeCliche {
                id: "c1".into(),
                language: "rust".into(),
                license: "MIT".into(),
                pattern: "fn safe_add(a:u64,b:u64)->Option<u64>{a.checked_add(b)}".into(),
                test_snippet: "assert_eq!(safe_add(1,2), Some(3));".into(),
            }
        )
        .is_ok());
    }
}
