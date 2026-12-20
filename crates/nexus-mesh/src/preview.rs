// =============================================================================
// File: crates/nexus-mesh/src/preview.rs
// Purpose: Publish-preview diff inspector (encyclopedia CAP-215): before a capsule is shared
//          outside the team, render the exact list of everything it would export (every claim,
//          dataset row, licence/domain tag and micro-cell id, plus the scrubber counts) and
//          require an explicit Ed25519 approval by an allow-listed human approver over the
//          digest of that exact preview. Default: deny. The CLI renders it (`nexus-mesh
//          preview-skill` / `approve-skill`); the desktop Mesh panel shows the same lines.
// Inputs:  capsule bytes, an [`Approval`], the approver allow-list, the CAP-214 audit report.
// Outputs: preview lines + digest; publication into a registry only when approved.
// Security controls: NIST AC-3 / CISA Secure by Design "secure by default": nothing is published
//          without a signature over the exact bytes shown (no silent background upload,
//          CWE-359); the approval binds the capsule id AND the preview digest, so approving one
//          preview cannot publish a different capsule (CWE-345); memorisation audit must be
//          clean (CAP-214).
// Dependencies: crate identity.rs, skill.rs, cas.rs, memaudit.rs.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::cas::{Registry, RegistryEntry};
use crate::identity::{verify, MeshIdentity, Purpose};
use crate::memaudit::AuditReport;
use crate::skill::Capsule;
use crate::{MeshError, Result};

/// One line of the preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    /// `claim`, `row`, `tag`, `cell`, `scrub`, `meta`.
    pub kind: String,
    /// The exact text that will leave the node.
    pub text: String,
}

/// A rendered preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preview {
    /// Capsule id.
    pub capsule_id: String,
    /// Every exported item, in capsule order.
    pub lines: Vec<Line>,
    /// SHA-256 over capsule id and every line.
    pub digest: String,
}

/// Builds the preview of a capsule.
pub fn build(capsule: &[u8]) -> Result<Preview> {
    let c = Capsule::parse(capsule)?;
    let m = &c.manifest;
    let mut lines = vec![Line {
        kind: "meta".into(),
        text: format!(
            "{} {} from namespace {} by {}",
            m.name, m.version, m.namespace, m.publisher_pubkey
        ),
    }];
    for t in &m.domain_tags {
        lines.push(Line {
            kind: "tag".into(),
            text: t.clone(),
        });
    }
    for cl in &c.claims {
        lines.push(Line {
            kind: "claim".into(),
            text: format!("{} | {} | {}", cl.subject, cl.predicate, cl.object),
        });
    }
    for r in &c.rows {
        lines.push(Line {
            kind: "row".into(),
            text: format!(
                "problem: {} | solution: {} | tags: {}",
                r.problem,
                r.solution_pattern,
                r.tags.join(",")
            ),
        });
    }
    for id in &m.cell_ids {
        lines.push(Line {
            kind: "cell".into(),
            text: id.clone(),
        });
    }
    for (k, v) in &m.scrub_counts {
        lines.push(Line {
            kind: "scrub".into(),
            text: format!("{k}={v}"),
        });
    }
    let mut h: Vec<Vec<u8>> = vec![c.capsule_id.as_bytes().to_vec()];
    h.extend(
        lines
            .iter()
            .map(|l| format!("{}\u{1f}{}", l.kind, l.text).into_bytes()),
    );
    let parts: Vec<&[u8]> = h.iter().map(|v| v.as_slice()).collect();
    let digest = hex::encode(crate::sha256(&parts));
    Ok(Preview {
        capsule_id: c.capsule_id,
        lines,
        digest,
    })
}

/// Plain-text rendering for the terminal (one line per exported item, `+ ` prefix like a diff).
pub fn render(p: &Preview) -> String {
    let mut s = format!("capsule {}\npreview digest {}\n", p.capsule_id, p.digest);
    for l in &p.lines {
        // SECURITY: control characters are escaped so a crafted claim cannot rewrite the
        // terminal or hide lines (CWE-150).
        let safe: String = l
            .text
            .chars()
            .map(|ch| if ch.is_control() { '?' } else { ch })
            .collect();
        s += &format!("+ {:<5} {}\n", l.kind, safe);
    }
    s
}

/// An approver's signature over one preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Capsule id.
    pub capsule_id: String,
    /// Preview digest.
    pub digest: String,
    /// Approver key (hex).
    pub approver: String,
    /// Signature (hex).
    pub sig: String,
}

fn approval_body(capsule_id: &str, digest: &str) -> Vec<u8> {
    format!("{capsule_id}\n{digest}").into_bytes()
}

/// Signs the preview (called only after the human confirmed it).
pub fn approve(approver: &MeshIdentity, p: &Preview) -> Approval {
    Approval {
        capsule_id: p.capsule_id.clone(),
        digest: p.digest.clone(),
        approver: approver.public_hex(),
        sig: hex::encode(approver.sign(
            Purpose::PublishApproval,
            &approval_body(&p.capsule_id, &p.digest),
        )),
    }
}

/// Publishes into `reg` only with a valid approval of THIS capsule's preview by an allowed
/// approver and a clean memorisation audit.
///
/// Errors: `approval_required` (none given: default deny), `approver_not_allowed`,
/// `approval_mismatch`, `approval_sig`, `memorisation_detected`, registry errors.
pub fn publish(
    reg: &Registry,
    capsule: &[u8],
    approval: Option<&Approval>,
    approvers: &[[u8; 32]],
    audit: &AuditReport,
) -> Result<RegistryEntry> {
    let a = approval.ok_or(MeshError("approval_required"))?;
    let pk: [u8; 32] =
        crate::parse_hex(&a.approver).map_err(|_| MeshError("approver_not_allowed"))?;
    if !approvers.contains(&pk) {
        return Err(MeshError("approver_not_allowed"));
    }
    let p = build(capsule)?;
    if a.capsule_id != p.capsule_id || a.digest != p.digest {
        return Err(MeshError("approval_mismatch"));
    }
    let sig = hex::decode(&a.sig).map_err(|_| MeshError("approval_sig"))?;
    if !verify(
        &pk,
        Purpose::PublishApproval,
        &approval_body(&p.capsule_id, &p.digest),
        &sig,
    ) {
        return Err(MeshError("approval_sig"));
    }
    if audit.blocked() {
        return Err(MeshError("memorisation_detected"));
    }
    reg.publish(capsule)
}
