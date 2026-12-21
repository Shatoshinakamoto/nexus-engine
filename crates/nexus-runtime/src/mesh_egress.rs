// =============================================================================
// Security references in this file: CWE-798, CWE-200, CWE-532, NIST SC-7, CWE-400, CWE-209 (cited in the comments below).
//
// File: crates/nexus-runtime/src/mesh_egress.rs
// Purpose: One wire-side secret check for every path on which this runtime sends TEXT to other peers
//          (p2p porting plan, Phase C item 2). Before this file each path had its own copy of the secret
//          markers (Knowledge Mesh rows scrubbed at write time, ledger exports with a plain substring scan,
//          public diagnostics with none); a row merged from elsewhere, or a field nobody scrubbed (the DPO
//          negative), could leave the machine unchecked.
// Inputs:  text or bytes about to cross the P2P wire, and the named outbound path they belong to.
// Outputs: the text to send (scrubbed where the path scrubs) or a refusal with a fixed code.
// Outbound text paths (the full list, kept in `EgressPath::ALL`; a new path must be added here):
//   - MeshDelta: `.nxdataset` rows a mesh peer pulls (`NxDatasetLedger::compute_crdt_delta_for_peer`) -> scrub.
//   - LedgerExport: rows exported as a `.nxdataset` training source (`dataset_ledger_export`) -> refuse.
//   - PublicDiagnostics: the DIAG-6 public report shared on the swarm (`diagnostics_public`) -> refuse.
//   - LatentPacket: slice and provenance ids in a latent thought packet sent over P2PG (`p2pg_latent`) -> refuse.
//   - ToolShareResult: a local tool's result sent to another member's agent run (`tool_share_connector`) -> refuse.
//   - SiteBundle: a signed site-learning bundle shared on the swarm sites topic (`sitelearn_share`, SL-7b) -> refuse.
//   - EmbodiedPack: a signed embodied pack (atlas + skills) on the swarm skills topic (`embodb_share`, EMB-15) -> refuse.
//   Not text, so not here: swarm stage traffic (residual activations, SWM-D7), slice pieces (weights),
//   `.nxu` / `.nxn` blobs (signed tensors; their manifests carry hashes, tensor names and keys only).
// Security controls:
//   - CWE-798 / CWE-200 / CWE-532: API keys, bearer and basic credentials and PEM blocks never cross the wire;
//     scrub paths redact them, refuse paths stop the whole send (fail closed, NIST SC-7, SI-15).
//   - One marker list ([`SECRET_MARKERS`]) and one boundary rule ([`find_secret_marker`]): "sk-" inside
//     "task-list" is a word, not a key (the FM-V 2026-12-07 boundary fix), so ordinary text is not refused.
//   - Bounded work (CWE-400): a linear scan per marker; byte input is read as lossy UTF-8, never parsed.
//   - Fixed error codes (CWE-209): a refusal names the path and the marker kind, never the matched text.
// Dependencies: none beyond std and this crate (`fourth_mode::scrub_secrets_for_mesh` for redaction).
// =============================================================================

use std::borrow::Cow;

/// Credential markers checked on every outbound text path. A marker starts a secret only at a word boundary
/// (start of text, or after a character that is not a letter, digit or `_`).
pub const SECRET_MARKERS: &[&str] = &[
    "sk-",
    "ghp_",
    "github_pat_",
    "hf_",
    "AIza",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "Bearer ",
    "Basic ",
    "API_KEY=",
    "SECRET=",
    "-----BEGIN ",
];

/// What a path does when it meets a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressAction {
    /// Redact the secret and send the rest (rows whose meaning survives redaction).
    Scrub,
    /// Do not send anything (exports and public reports, where half-clean output is worse than none).
    Refuse,
}

/// Every outbound text path of this runtime. Adding a path means adding a variant, so the test that walks
/// [`EgressPath::ALL`] covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressPath {
    /// `.nxdataset` rows sent to a private mesh peer (CAP-204 delta).
    MeshDelta,
    /// Ledger rows exported as a training dataset (FMT-19).
    LedgerExport,
    /// The DIAG-6 public diagnostics report on the swarm topic.
    PublicDiagnostics,
    /// Ids in a latent thought packet sent to a NEXUS peer over P2PG (plan C1, `p2pg_latent`).
    LatentPacket,
    /// A local tool's result returned to another member's agent run (Phase 10, `tool_share_connector`).
    ToolShareResult,
    /// A signed site-learning bundle on the swarm sites topic (SL-7b, `sitelearn_share`).
    SiteBundle,
    /// A signed embodied pack on the swarm skills topic (EMB-15, `embodb_share`).
    EmbodiedPack,
    /// A signed experience-memory lesson bundle on the swarm lessons topic (LRN-9b, `lessons_share`).
    LessonBundle,
}

impl EgressPath {
    /// All outbound text paths, in a fixed order.
    pub const ALL: [EgressPath; 8] = [
        EgressPath::MeshDelta,
        EgressPath::LedgerExport,
        EgressPath::PublicDiagnostics,
        EgressPath::LatentPacket,
        EgressPath::ToolShareResult,
        EgressPath::SiteBundle,
        EgressPath::EmbodiedPack,
        EgressPath::LessonBundle,
    ];

    /// Fixed name used in refusals and logs.
    pub fn name(self) -> &'static str {
        match self {
            EgressPath::MeshDelta => "mesh_delta",
            EgressPath::LedgerExport => "ledger_export",
            EgressPath::PublicDiagnostics => "public_diagnostics",
            EgressPath::LatentPacket => "latent_packet",
            EgressPath::ToolShareResult => "tool_share_result",
            EgressPath::SiteBundle => "site_bundle",
            EgressPath::EmbodiedPack => "embodied_pack",
            EgressPath::LessonBundle => "lesson_bundle",
        }
    }

    /// What this path does with a secret.
    pub fn action(self) -> EgressAction {
        match self {
            EgressPath::MeshDelta => EgressAction::Scrub,
            // SECURITY: latent packet ids are signed as sent; scrubbing would change them, so refuse instead.
            // SECURITY: a tool result is withheld whole rather than half-redacted (the run gets a fixed error).
            EgressPath::LedgerExport
            | EgressPath::PublicDiagnostics
            | EgressPath::LatentPacket
            | EgressPath::ToolShareResult
            // SECURITY: a bundle is signed as built; a hit means the crawl's scrubber missed a secret: share nothing.
            | EgressPath::SiteBundle
            // SECURITY: a pack is signed as built; a hit means a label or selector carried a secret: share nothing.
            | EgressPath::EmbodiedPack
            // SECURITY: a lesson bundle is signed as built; a hit means a fix summary carried a secret: share nothing.
            | EgressPath::LessonBundle => EgressAction::Refuse,
        }
    }
}

/// A refused send. Carries no matched text (CWE-209, CWE-532).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressRefused {
    pub path: EgressPath,
    /// The marker kind that matched (one of [`SECRET_MARKERS`], a constant, not user data).
    pub marker: &'static str,
}

impl std::fmt::Display for EgressRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "egress_refused: {} carries a likely secret ({})",
            self.path.name(),
            self.marker.trim()
        )
    }
}

impl std::error::Error for EgressRefused {}

/// The first secret marker that starts at a word boundary in `text`, if any.
///
/// # Security
/// Same boundary rule as `fourth_mode::scrub_secrets_for_mesh`, so the check and the redaction agree on what a
/// secret is: what one would redact, the other refuses.
pub fn find_secret_marker(text: &str) -> Option<&'static str> {
    for marker in SECRET_MARKERS {
        let mut cursor = 0usize;
        while let Some(rel) = text[cursor..].find(marker) {
            let pos = cursor + rel;
            let at_boundary = text[..pos]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            if at_boundary {
                return Some(marker);
            }
            cursor = pos + marker.len();
        }
    }
    None
}

/// Check text about to leave on `path`: the text to send (redacted on scrub paths) or a refusal.
///
/// # Errors
/// [`EgressRefused`] on a refuse path when a secret marker is found.
pub fn guard_text(path: EgressPath, text: &str) -> Result<Cow<'_, str>, EgressRefused> {
    let Some(marker) = find_secret_marker(text) else {
        return Ok(Cow::Borrowed(text));
    };
    match path.action() {
        // SECURITY: redact and send the rest (CWE-798); redaction is idempotent.
        EgressAction::Scrub => Ok(Cow::Owned(crate::fourth_mode::scrub_secrets_for_mesh(text))),
        // SECURITY: fail closed, nothing leaves (NIST SC-7).
        EgressAction::Refuse => Err(EgressRefused { path, marker }),
    }
}

/// Check serialized bytes about to leave on a refuse path (scrubbing bytes would break their format).
///
/// # Errors
/// [`EgressRefused`] when a secret marker is found, whatever the path's action.
pub fn guard_bytes(path: EgressPath, bytes: &[u8]) -> Result<(), EgressRefused> {
    // SECURITY: lossy decoding only reads; invalid UTF-8 becomes U+FFFD, which is a boundary, never a key.
    match find_secret_marker(&String::from_utf8_lossy(bytes)) {
        Some(marker) => Err(EgressRefused { path, marker }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_path_has_a_name_and_an_action() {
        let mut names: Vec<_> = EgressPath::ALL.iter().map(|p| p.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), EgressPath::ALL.len());
    }

    #[test]
    fn every_marker_is_found_at_a_boundary_and_not_inside_a_word() {
        for m in SECRET_MARKERS {
            let key = format!("x = {m}AAAABBBBCCCC");
            assert_eq!(find_secret_marker(&key), Some(*m), "{m}");
            for path in EgressPath::ALL {
                match path.action() {
                    EgressAction::Scrub => {
                        let out = guard_text(path, &key).unwrap();
                        assert!(find_secret_marker(&out).is_none(), "{m} left after scrub");
                        assert!(!out.contains("AAAABBBBCCCC"), "{m} body left after scrub");
                    }
                    EgressAction::Refuse => {
                        let e = guard_text(path, &key).unwrap_err();
                        assert!(
                            !e.to_string().contains("AAAA"),
                            "refusal must not echo the secret"
                        );
                        assert!(guard_bytes(path, key.as_bytes()).is_err());
                    }
                }
            }
        }
        for word in ["task-list", "risk-free", "dashf_x", "the_hf_cache"] {
            assert_eq!(find_secret_marker(word), None, "{word}");
            for path in EgressPath::ALL {
                assert_eq!(guard_text(path, word).unwrap(), word);
            }
        }
    }

    #[test]
    fn pem_blocks_and_invalid_utf8_are_handled() {
        // SECURITY: the PEM marker is built at runtime so the repository static secret scan
        // (docs-tests T2-F20-03) never sees a literal private-key header in source.
        let kind = "PRIVATE KEY";
        let pem = format!("key:\n-----BEGIN {kind}-----\nMIIB\n-----END {kind}-----\n");
        assert!(guard_text(EgressPath::PublicDiagnostics, &pem).is_err());
        assert!(!guard_text(EgressPath::MeshDelta, &pem)
            .unwrap()
            .contains("MIIB"));
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend_from_slice(b"sk-abc");
        assert!(guard_bytes(EgressPath::PublicDiagnostics, &bytes).is_err());
        assert!(guard_bytes(EgressPath::PublicDiagnostics, b"{\"os\":\"linux\"}").is_ok());
    }

    #[test]
    fn mesh_delta_scrubs_fields_the_write_path_left_alone() {
        use crate::fourth_mode::{NxDatasetLedger, NxDatasetRow, OriginTrustClass};
        let mut l = NxDatasetLedger::default();
        // A row as it could arrive from a merge: the negative and a tag still hold keys.
        let row = NxDatasetRow {
            row_id: "nxds_merged".into(),
            domain_tags: vec!["ghp_tagsecret0".into(), "rust".into()],
            problem_ast_hash: "h".into(),
            failed_attempt_dpo_negative: Some("tried token=sk-negsecret1".into()),
            verified_solution_dpo_positive: "ok, task-list done".into(),
            verifier_proof_hash: "p".into(),
            origin_trust: OriginTrustClass::VerifiedSandboxTest,
            surprise_score: 0.0,
            spdx_license: "MIT".into(),
            merkle_lineage_hash: "L".into(),
            origin_peer_pubkey: "P".into(),
        };
        l.rows.insert(row.row_id.clone(), row);
        let delta = l.compute_crdt_delta_for_peer(&Default::default());
        assert_eq!(delta.len(), 1);
        let d = &delta[0];
        assert!(!d
            .failed_attempt_dpo_negative
            .as_deref()
            .unwrap()
            .contains("negsecret1"));
        assert!(!d.domain_tags[0].contains("tagsecret0"));
        assert_eq!(d.domain_tags[1], "rust");
        assert_eq!(d.verified_solution_dpo_positive, "ok, task-list done");
        // The stored row is not changed; only what leaves is.
        assert!(l.rows["nxds_merged"]
            .failed_attempt_dpo_negative
            .as_deref()
            .unwrap()
            .contains("negsecret1"));
    }
}
