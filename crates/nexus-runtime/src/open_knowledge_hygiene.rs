//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/open_knowledge_hygiene.rs
// Purpose: Section A-8 / KNOW-07..10 — deterministic dataset hygiene gate for
//          OpenKnowledge manifests: linear-time secret & PII scanner (no
//          backtracking regexes, CWE-1333), exact SHA-256 deduplication,
//          held-out benchmark n-gram contamination detector, and deterministic
//          `nexus-dataset-pack/v1` Merkle manifest builder with fail-closed
//          provenance & licence gates.
// Security & Legal Controls:
//   - Fails closed on detected secrets/PII, missing provenance, unverified
//     licences, NoDerivs, or benchmark contamination overlap (NIST SI-10,
//     CWE-20, CWE-200, CWE-532, CWE-798).
//   - Never logs matched secret values; emits kind + byte offset only.
//   - Bounded row count, text scan length, and shingle set size (CWE-400).
// Dependencies: `serde`, `sha2`, `open_knowledge` (no new crates).
// =============================================================================

//! Dataset hygiene, secret/PII scanning, deduplication, contamination checks,
//! and deterministic `nexus-dataset-pack/v1` manifests (`KNOW-07..10`).

use crate::open_knowledge::{IngestDestination, LicensePolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};

/// Pack manifest schema identifier.
pub const PACK_SCHEMA: &str = "nexus-dataset-pack/v1";
/// Maximum dataset rows checked in a single hygiene pass (`CWE-400`).
pub const MAX_HYGIENE_ROWS: usize = 50_000;
/// Maximum bytes scanned per row for secret/PII signatures (`CWE-400`).
pub const MAX_SCAN_BYTES: usize = 256 * 1024;
/// Maximum shingles emitted per row when checking contamination (`CWE-400`).
pub const MAX_SHINGLES_PER_ROW: usize = 4_096;

/// Category of potentially sensitive content detected in a dataset row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HygieneFindingKind {
    OpenAiKey,
    GitHubToken,
    AwsAccessKey,
    PrivateKeyPem,
    EmailAddress,
    SsnPattern,
}

/// One secret or PII finding (never echoes the matched value, `CWE-532`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneFinding {
    pub kind: HygieneFindingKind,
    pub byte_offset: usize,
}

/// Minimal metadata + text excerpt for one candidate dataset row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneRow {
    pub id: String,
    pub source_id: String,
    pub license: String,
    pub license_verified: bool,
    pub commercial_ok: bool,
    pub provenance_note: String,
    pub text: String,
}

/// Outcome of hygiene scanning across a batch of rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneReport {
    pub accepted_ids: Vec<String>,
    pub accepted_digests: Vec<String>,
    pub duplicate_ids: Vec<String>,
    pub contaminated_ids: Vec<String>,
    pub sensitive_hits: Vec<(String, Vec<HygieneFinding>)>,
    pub refused_license_or_provenance: Vec<(String, String)>,
}

/// Signed/hash-addressed deterministic dataset pack manifest (`nexus-dataset-pack/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetPackManifest {
    pub schema: String,
    pub pack_id: String,
    pub destination: IngestDestination,
    pub row_count: usize,
    pub merkle_root_sha256: String,
    pub source_ids: Vec<String>,
    pub row_digests: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_email_local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
}

fn is_domain_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-'
}

/// Linear-time scanner for high-signal secret tokens, PEM headers, email addresses,
/// and hyphenated SSN shapes. Returns finding kinds and offsets only (`CWE-532`).
pub fn scan_text_hygiene(text: &str) -> Vec<HygieneFinding> {
    let bytes = &text.as_bytes()[..text.len().min(MAX_SCAN_BYTES)];
    let mut findings = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &bytes[i..];

        if rest.starts_with(b"-----BEGIN ") && rest.len() >= 25 {
            let window = &rest[..rest.len().min(80)];
            if window.windows(11).any(|w| w == b"PRIVATE KEY") {
                findings.push(HygieneFinding {
                    kind: HygieneFindingKind::PrivateKeyPem,
                    byte_offset: i,
                });
                i += 11;
                continue;
            }
        }

        let boundary = i == 0 || !is_token_char(bytes[i - 1]);
        if boundary && rest.starts_with(b"sk-") {
            let len = rest
                .iter()
                .skip(3)
                .take_while(|&&b| is_token_char(b))
                .count();
            if len >= 20 {
                findings.push(HygieneFinding {
                    kind: HygieneFindingKind::OpenAiKey,
                    byte_offset: i,
                });
                i += 3 + len;
                continue;
            }
        }
        if boundary
            && (rest.starts_with(b"ghp_")
                || rest.starts_with(b"gho_")
                || rest.starts_with(b"github_pat_"))
        {
            let prefix = if rest.starts_with(b"github_pat_") {
                11
            } else {
                4
            };
            let len = rest
                .iter()
                .skip(prefix)
                .take_while(|&&b| is_token_char(b))
                .count();
            if len >= 20 {
                findings.push(HygieneFinding {
                    kind: HygieneFindingKind::GitHubToken,
                    byte_offset: i,
                });
                i += prefix + len;
                continue;
            }
        }
        if boundary && rest.starts_with(b"AKIA") && rest.len() >= 20 {
            let ok = rest[4..20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            let trailing_ok = rest.len() == 20 || !is_token_char(rest[20]);
            if ok && trailing_ok {
                findings.push(HygieneFinding {
                    kind: HygieneFindingKind::AwsAccessKey,
                    byte_offset: i,
                });
                i += 20;
                continue;
            }
        }
        if boundary && rest.len() >= 11 && rest[3] == b'-' && rest[6] == b'-' {
            let digits_ok = rest[0..3].iter().all(u8::is_ascii_digit)
                && rest[4..6].iter().all(u8::is_ascii_digit)
                && rest[7..11].iter().all(u8::is_ascii_digit);
            let trailing_ok = rest.len() == 11 || !bytes[i + 11].is_ascii_digit();
            if digits_ok && trailing_ok {
                findings.push(HygieneFinding {
                    kind: HygieneFindingKind::SsnPattern,
                    byte_offset: i,
                });
                i += 11;
                continue;
            }
        }

        if bytes[i] == b'@' && i > 0 && i + 3 < bytes.len() {
            let mut l = i;
            while l > 0 && is_email_local_char(bytes[l - 1]) {
                l -= 1;
            }
            let mut r = i + 1;
            while r < bytes.len() && is_domain_char(bytes[r]) {
                r += 1;
            }
            let domain = &bytes[i + 1..r];
            if i > l
                && domain.len() >= 4
                && domain.contains(&b'.')
                && !domain.starts_with(b".")
                && !domain.ends_with(b".")
            {
                findings.push(HygieneFinding {
                    kind: HygieneFindingKind::EmailAddress,
                    byte_offset: l,
                });
                i = r;
                continue;
            }
        }

        i += 1;
    }

    findings
}

/// Computes lowercase whitespace-normalized n-gram hashes for contamination checks.
pub fn text_shingles(text: &str, shingle_words: usize) -> HashSet<String> {
    let n = shingle_words.max(1);
    let words: Vec<String> = text
        .split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| !c.is_alphanumeric())
                .to_ascii_lowercase()
        })
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() < n {
        return HashSet::new();
    }
    let mut out = HashSet::new();
    for win in words.windows(n).take(MAX_SHINGLES_PER_ROW) {
        out.insert(sha256_hex(win.join(" ").as_bytes()));
    }
    out
}

fn check_row_rights(
    row: &HygieneRow,
    policy: LicensePolicy,
    dest: IngestDestination,
) -> Option<&'static str> {
    if row.provenance_note.trim().is_empty() {
        return Some("missing_provenance");
    }
    let lic = row.license.trim().to_ascii_lowercase();
    if lic.is_empty() || lic == "unknown" || lic.contains("verify-per-file") {
        return Some("unverified_license");
    }
    if dest != IngestDestination::DownloadOnly && (lic.contains("-nd") || lic.contains("noderivs"))
    {
        return Some("noderivs_blocked");
    }
    let require_verified =
        policy.require_verified_license || dest == IngestDestination::PrepareTrainingJsonl;
    if require_verified && !row.license_verified {
        return Some("unverified_license");
    }
    if !policy.allow_non_commercial && (!row.commercial_ok || lic.contains("-nc")) {
        return Some("non_commercial_blocked");
    }
    None
}

/// Evaluates dataset rows for licence/provenance compliance, secrets/PII, exact
/// deduplication, and held-out benchmark contamination overlap.
pub fn evaluate_dataset_hygiene(
    rows: &[HygieneRow],
    heldout_shingles: &HashSet<String>,
    shingle_words: usize,
    policy: LicensePolicy,
    destination: IngestDestination,
) -> Result<HygieneReport, &'static str> {
    if rows.len() > MAX_HYGIENE_ROWS {
        return Err("dataset batch exceeds max hygiene row count");
    }
    let mut seen_digests = HashSet::new();
    let mut accepted_ids = Vec::new();
    let mut accepted_digests = Vec::new();
    let mut duplicate_ids = Vec::new();
    let mut contaminated_ids = Vec::new();
    let mut sensitive_hits = Vec::new();
    let mut refused_license_or_provenance = Vec::new();

    for row in rows {
        if let Some(reason) = check_row_rights(row, policy, destination) {
            refused_license_or_provenance.push((row.id.clone(), reason.to_string()));
            continue;
        }
        let hits = scan_text_hygiene(&row.text);
        if !hits.is_empty() {
            sensitive_hits.push((row.id.clone(), hits));
            continue;
        }
        let norm = row.text.split_whitespace().collect::<Vec<_>>().join(" ");
        let digest = sha256_hex(norm.as_bytes());
        if !seen_digests.insert(digest.clone()) {
            duplicate_ids.push(row.id.clone());
            continue;
        }
        if !heldout_shingles.is_empty() {
            let shingles = text_shingles(&norm, shingle_words);
            if shingles.iter().any(|s| heldout_shingles.contains(s)) {
                contaminated_ids.push(row.id.clone());
                continue;
            }
        }
        accepted_ids.push(row.id.clone());
        accepted_digests.push(digest);
    }

    Ok(HygieneReport {
        accepted_ids,
        accepted_digests,
        duplicate_ids,
        contaminated_ids,
        sensitive_hits,
        refused_license_or_provenance,
    })
}

/// Computes a deterministic binary SHA-256 Merkle root over sorted leaf hex digests.
pub fn merkle_root_hex(digests: &[String]) -> String {
    if digests.is_empty() {
        return sha256_hex(b"");
    }
    let mut level: Vec<String> = digests.to_vec();
    level.sort();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let combined = if pair.len() == 2 {
                format!("{}:{}", pair[0], pair[1])
            } else {
                format!("{}:{}", pair[0], pair[0])
            };
            next.push(sha256_hex(combined.as_bytes()));
        }
        level = next;
    }
    level.remove(0)
}

/// Builds a deterministic `nexus-dataset-pack/v1` manifest from hygiene-accepted rows only.
/// Fails closed if `accepted_ids` is empty or if `pack_id` is empty/contains unsafe chars.
pub fn build_dataset_pack_manifest(
    pack_id: &str,
    rows: &[HygieneRow],
    report: &HygieneReport,
    destination: IngestDestination,
) -> Result<DatasetPackManifest, &'static str> {
    if pack_id.is_empty()
        || pack_id.len() > 64
        || !pack_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("invalid pack_id");
    }
    if report.accepted_ids.is_empty() {
        return Err("no accepted rows available to build dataset pack");
    }
    let accepted: HashSet<&str> = report.accepted_ids.iter().map(String::as_str).collect();
    let mut sources = BTreeSet::new();
    for r in rows {
        if accepted.contains(r.id.as_str()) {
            sources.insert(r.source_id.clone());
        }
    }
    let mut row_digests = report.accepted_digests.clone();
    row_digests.sort();
    Ok(DatasetPackManifest {
        schema: PACK_SCHEMA.to_string(),
        pack_id: pack_id.to_string(),
        destination,
        row_count: row_digests.len(),
        merkle_root_sha256: merkle_root_hex(&row_digests),
        source_ids: sources.into_iter().collect(),
        row_digests,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_row(id: &str, text: &str) -> HygieneRow {
        HygieneRow {
            id: id.into(),
            source_id: "openstax".into(),
            license: "CC-BY-4.0".into(),
            license_verified: true,
            commercial_ok: true,
            provenance_note: "OpenStax official release".into(),
            text: text.into(),
        }
    }

    #[test]
    fn detects_secrets_and_pii_without_echoing_values() {
        let secret_sample = ["token=", "sk-", "1234567890", "abcdefghijklmnop"].concat();
        let gh_sample = ["ghp", "_", "1234567890", "abcdefghijklmnop"].concat();
        let pem_sample = ["-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----"].concat();
        let text = format!(
            "{secret_sample} {gh_sample} contact alice@example.org or 123-45-6789 {pem_sample}"
        );
        let findings = scan_text_hygiene(&text);
        let kinds: Vec<_> = findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&HygieneFindingKind::OpenAiKey));
        assert!(kinds.contains(&HygieneFindingKind::GitHubToken));
        assert!(kinds.contains(&HygieneFindingKind::EmailAddress));
        assert!(kinds.contains(&HygieneFindingKind::SsnPattern));
        assert!(kinds.contains(&HygieneFindingKind::PrivateKeyPem));
    }

    #[test]
    fn deduplicates_filters_contamination_and_builds_deterministic_manifest() {
        let heldout = text_shingles("the quick brown fox jumps over the lazy dog", 4);
        let rows = vec![
            ok_row(
                "r1",
                "Rust ownership enforces memory safety without garbage collection.",
            ),
            ok_row(
                "r2",
                "Rust   ownership enforces memory safety without garbage collection.",
            ),
            ok_row("r3", "Prefix text the quick brown fox jumps over suffix"),
            ok_row("r4", "Write to admin@example.org for credentials"),
            HygieneRow {
                license: "CC-BY-ND-4.0".into(),
                ..ok_row("r5", "Clean text with NoDerivs license.")
            },
            HygieneRow {
                provenance_note: "".into(),
                ..ok_row("r6", "Clean text missing provenance.")
            },
        ];
        let report = evaluate_dataset_hygiene(
            &rows,
            &heldout,
            4,
            LicensePolicy::default(),
            IngestDestination::PrepareTrainingJsonl,
        )
        .expect("hygiene eval");
        assert_eq!(report.accepted_ids, vec!["r1"]);
        assert_eq!(report.duplicate_ids, vec!["r2"]);
        assert_eq!(report.contaminated_ids, vec!["r3"]);
        assert_eq!(report.sensitive_hits.len(), 1);
        assert_eq!(report.sensitive_hits[0].0, "r4");
        assert_eq!(report.refused_license_or_provenance.len(), 2);

        let m1 = build_dataset_pack_manifest(
            "pack_01",
            &rows,
            &report,
            IngestDestination::PrepareTrainingJsonl,
        )
        .expect("manifest");
        let m2 = build_dataset_pack_manifest(
            "pack_01",
            &rows,
            &report,
            IngestDestination::PrepareTrainingJsonl,
        )
        .expect("manifest");
        assert_eq!(m1, m2);
        assert_eq!(m1.schema, PACK_SCHEMA);
        assert_eq!(m1.row_count, 1);
        assert_eq!(m1.merkle_root_sha256.len(), 64);
    }

    #[test]
    fn refuses_empty_or_invalid_pack_manifest() {
        let empty = HygieneReport {
            accepted_ids: vec![],
            accepted_digests: vec![],
            duplicate_ids: vec![],
            contaminated_ids: vec![],
            sensitive_hits: vec![],
            refused_license_or_provenance: vec![],
        };
        assert!(
            build_dataset_pack_manifest("p1", &[], &empty, IngestDestination::DownloadOnly)
                .is_err()
        );
        assert!(build_dataset_pack_manifest(
            "../bad",
            &[],
            &empty,
            IngestDestination::DownloadOnly
        )
        .is_err());
    }
}
