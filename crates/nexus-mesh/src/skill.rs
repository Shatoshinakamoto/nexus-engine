//! File: crates/nexus-mesh/src/skill.rs
//!
//! Purpose: signed `.nxskill` capsules (`CAP-206`, API `CAP-538`). A capsule bundles a domain's
//! 4 KiB micro-cells, their 64-D concept centroids, supporting knowledge claims, verified dataset
//! rows and the held-out tests a receiver re-runs before mounting anything.
//!
//! File = one `NXMF` frame of kind `Skill` whose payload is seven u32-length-prefixed fields:
//! `manifest JSON | cells | centroids | claims JSONL | rows JSONL | held-out JSONL | signature`.
//! The Ed25519 signature (purpose `nxskill`) covers the SHA-256 of the first six fields.
//!
//! Trust boundary: capsules come from peers, registries and USB media (untrusted). Building a
//! capsule is the egress boundary: every text goes through the mandatory scrubber first.
//!
//! Security controls:
//! - Export only from namespaces with `allow_export = true` (deny by default, NIST AC-4).
//! - Mandatory scrubbing + raw-conversation refusal of every claim, row and test (CAP-207/208).
//! - Cross-tenant exports carrying micro-cells need a DP receipt within `max_epsilon`
//!   (CAP-213 option; the accountant itself is `dp.rs` in nexus-runtime).
//! - Size caps: 50 MiB per capsule, 4096-byte cells, finite centroids, 100 000 lines per section
//!   (CWE-400, CWE-770); section digests in the manifest must match (CWE-345).
//! - Parsing never trusts the manifest's numbers: lengths are recomputed from the bytes.
//!
//! Dependencies: ring (through identity), serde_json, sha2.

use serde::{Deserialize, Serialize};

use crate::config::{MeshConfig, MAX_CAPSULE_BYTES};
use crate::frame::{self, FieldReader, FrameKind};
use crate::identity::{self, MeshIdentity, Purpose};
use crate::scrubber::{self, GeneralizedRecord, ItemKind, Policy, Report};
use crate::store::Claim;
use crate::{parse_hex, MeshError, Result};

/// Micro-cell size in bytes.
pub const CELL_BYTES: usize = 4096;
/// Centroid dimension.
pub const CENTROID_DIM: usize = 64;
/// Lines per JSONL section.
pub const MAX_LINES: usize = 100_000;
/// Format tag.
pub const FORMAT: &str = "nxskill/1";

/// A held-out test the receiver re-runs locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldOutTest {
    /// Prompt / input.
    pub input: String,
    /// Expected output (exact or substring, decided by the receiver's verifier).
    pub expected: String,
}

/// A differential-privacy receipt for cross-tenant exports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpReceipt {
    /// Spent epsilon.
    pub epsilon: f64,
    /// Delta.
    pub delta: f64,
    /// Noise multiplier.
    pub noise_multiplier: f64,
    /// Clip norm.
    pub clip_norm: f64,
}

/// Section digest entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectionDigest {
    /// SHA-256 hex.
    pub sha256: String,
    /// Byte length.
    pub len: u64,
}

/// Capsule manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Always `nxskill/1`.
    pub format: String,
    /// Skill name (`[a-z0-9][a-z0-9-]{0,62}`).
    pub name: String,
    /// Version (<= 32 chars).
    pub version: String,
    /// Namespace it was exported from.
    pub namespace: String,
    /// Domain tags.
    pub domain_tags: Vec<String>,
    /// Publisher public key (hex).
    pub publisher_pubkey: String,
    /// Creation time.
    pub created_at_ms: u64,
    /// SHA-256 of each cell (content-addressed ids).
    pub cell_ids: Vec<String>,
    /// Section digests: cells, centroids, claims, rows, heldout.
    pub sections: Vec<SectionDigest>,
    /// Scrubber counts.
    pub scrub_counts: std::collections::BTreeMap<String, u32>,
    /// DP receipt for cross-tenant exports.
    #[serde(default)]
    pub dp: Option<DpReceipt>,
}

/// A parsed, signature-checked capsule.
#[derive(Debug, Clone)]
pub struct Capsule {
    /// Manifest.
    pub manifest: Manifest,
    /// Cells.
    pub cells: Vec<Vec<u8>>,
    /// Centroids.
    pub centroids: Vec<[f32; CENTROID_DIM]>,
    /// Claims.
    pub claims: Vec<Claim>,
    /// Rows.
    pub rows: Vec<GeneralizedRecord>,
    /// Held-out tests.
    pub heldout: Vec<HeldOutTest>,
    /// Content id: SHA-256 of the signed body.
    pub capsule_id: String,
}

/// Builds a capsule.
#[derive(Debug, Default)]
pub struct Builder {
    name: String,
    version: String,
    namespace: String,
    tags: Vec<String>,
    cells: Vec<Vec<u8>>,
    centroids: Vec<[f32; CENTROID_DIM]>,
    claims: Vec<Claim>,
    rows: Vec<GeneralizedRecord>,
    heldout: Vec<HeldOutTest>,
    dp: Option<DpReceipt>,
}

fn digest(b: &[u8]) -> SectionDigest {
    use sha2::{Digest, Sha256};
    SectionDigest {
        sha256: hex::encode(Sha256::digest(b)),
        len: b.len() as u64,
    }
}

fn jsonl<T: Serialize>(items: &[T]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for i in items {
        serde_json::to_writer(&mut out, i).map_err(|_| MeshError("encode"))?;
        out.push(b'\n');
    }
    Ok(out)
}

fn parse_jsonl<T: for<'de> Deserialize<'de>>(b: &[u8]) -> Result<Vec<T>> {
    let text = std::str::from_utf8(b).map_err(|_| MeshError("capsule_utf8"))?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        if out.len() >= MAX_LINES {
            return Err(MeshError("capsule_too_many_lines"));
        }
        out.push(serde_json::from_str(line).map_err(|_| MeshError("capsule_json"))?);
    }
    Ok(out)
}

fn validate_name(s: &str) -> Result<()> {
    crate::config::validate_namespace_name(s).map_err(|_| MeshError("bad_skill_name"))
}

impl Builder {
    /// Starts a capsule.
    pub fn new(name: &str, version: &str, namespace: &str, tags: &[&str]) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            namespace: namespace.into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..Default::default()
        }
    }

    /// Adds a 4 KiB micro-cell with its centroid.
    pub fn cell(mut self, cell: Vec<u8>, centroid: [f32; CENTROID_DIM]) -> Self {
        self.cells.push(cell);
        self.centroids.push(centroid);
        self
    }

    /// Adds a knowledge claim.
    pub fn claim(mut self, c: Claim) -> Self {
        self.claims.push(c);
        self
    }

    /// Adds a dataset row.
    pub fn row(mut self, r: GeneralizedRecord) -> Self {
        self.rows.push(r);
        self
    }

    /// Adds a held-out test.
    pub fn heldout(mut self, t: HeldOutTest) -> Self {
        self.heldout.push(t);
        self
    }

    /// Attaches a DP receipt.
    pub fn dp(mut self, d: DpReceipt) -> Self {
        self.dp = Some(d);
        self
    }

    /// Scrubs, checks policy, signs and encodes the capsule.
    ///
    /// Errors: `bad_skill_name`, `bad_version`, `bad_tag`, `unknown_namespace`,
    /// `export_not_allowed`, `bad_cell`, `bad_centroid`, `dp_required`, `dp_budget`,
    /// `capsule_too_large`, scrubber errors.
    pub fn build(
        self,
        id: &MeshIdentity,
        cfg: &MeshConfig,
        now_ms: u64,
    ) -> Result<(Vec<u8>, Report)> {
        validate_name(&self.name)?;
        let tel_name = self.name.clone();
        if self.version.is_empty()
            || self.version.len() > 32
            || !self.version.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(MeshError("bad_version"));
        }
        for t in &self.tags {
            crate::config::validate_tag(t)?;
        }
        let ns = cfg
            .namespaces
            .get(&self.namespace)
            .ok_or(MeshError("unknown_namespace"))?;
        if !ns.allow_export {
            // SECURITY: deny by default; exports need an explicit per-namespace switch (AC-4).
            return Err(MeshError("export_not_allowed"));
        }
        for (c, m) in self.cells.iter().zip(&self.centroids) {
            if c.len() != CELL_BYTES {
                return Err(MeshError("bad_cell"));
            }
            if m.iter().any(|v| !v.is_finite()) {
                return Err(MeshError("bad_centroid"));
            }
        }
        if ns.cross_tenant && !self.cells.is_empty() {
            let d = self.dp.as_ref().ok_or(MeshError("dp_required"))?;
            if !(d.epsilon.is_finite() && d.epsilon > 0.0 && d.epsilon <= cfg.privacy.max_epsilon)
                || !(d.delta > 0.0 && d.delta < 1e-3)
                || !(d.noise_multiplier > 0.0 && d.clip_norm > 0.0)
            {
                return Err(MeshError("dp_budget"));
            }
        }
        let policy = Policy::from_config(&cfg.airlock);
        let mut report = Report::default();
        let mut claims = Vec::with_capacity(self.claims.len());
        for c in &self.claims {
            let mut out = c.clone();
            for f in [&mut out.subject, &mut out.predicate, &mut out.object] {
                scrubber::refuse_raw_conversation(f)?;
                let (s, r) = scrubber::scrub(f, ItemKind::Text, &policy)?;
                *f = s;
                report.merge(&r);
            }
            claims.push(out);
        }
        let mut rows = Vec::with_capacity(self.rows.len());
        for r in &self.rows {
            let (s, rep) = scrubber::prepare_export(r, &policy)?;
            report.merge(&rep);
            rows.push(s);
        }
        let mut heldout = Vec::with_capacity(self.heldout.len());
        for t in &self.heldout {
            let (i, r1) = scrubber::scrub(&t.input, ItemKind::Text, &policy)?;
            let (e, r2) = scrubber::scrub(&t.expected, ItemKind::Text, &policy)?;
            report.merge(&r1);
            report.merge(&r2);
            heldout.push(HeldOutTest {
                input: i,
                expected: e,
            });
        }

        let cells_blob: Vec<u8> = self.cells.concat();
        let mut cent_blob = Vec::with_capacity(self.centroids.len() * CENTROID_DIM * 4);
        for m in &self.centroids {
            for v in m {
                cent_blob.extend_from_slice(&v.to_le_bytes());
            }
        }
        let claims_blob = jsonl(&claims)?;
        let rows_blob = jsonl(&rows)?;
        let held_blob = jsonl(&heldout)?;
        let manifest = Manifest {
            format: FORMAT.into(),
            name: self.name,
            version: self.version,
            namespace: self.namespace,
            domain_tags: self.tags,
            publisher_pubkey: id.public_hex(),
            created_at_ms: now_ms,
            cell_ids: self.cells.iter().map(|c| digest(c).sha256).collect(),
            sections: vec![
                digest(&cells_blob),
                digest(&cent_blob),
                digest(&claims_blob),
                digest(&rows_blob),
                digest(&held_blob),
            ],
            scrub_counts: report
                .redactions
                .iter()
                .map(|(k, v)| (k.to_string(), *v))
                .collect(),
            dp: self.dp,
        };
        let man = serde_json::to_vec(&manifest).map_err(|_| MeshError("encode"))?;
        let parts: [&[u8]; 6] = [
            &man,
            &cells_blob,
            &cent_blob,
            &claims_blob,
            &rows_blob,
            &held_blob,
        ];
        let body_hash = crate::sha256(&parts);
        let sig = id.sign(Purpose::Skill, &body_hash);
        let mut payload = Vec::new();
        for p in parts {
            frame::put_field(&mut payload, p)?;
        }
        frame::put_field(&mut payload, &sig)?;
        if payload.len() as u64 > MAX_CAPSULE_BYTES {
            return Err(MeshError("capsule_too_large"));
        }
        let framed = frame::encode(FrameKind::Skill, &payload)?;
        crate::telemetry::emit(
            "mesh.skill",
            &tel_name,
            crate::telemetry::Kind::Progress,
            framed.len() as f64,
            Some(MAX_CAPSULE_BYTES as f64),
            true,
        );
        Ok((framed, report))
    }
}

impl Capsule {
    /// Parses and verifies a capsule (frame, sizes, section digests, publisher signature). This
    /// proves integrity and authorship only; whether the publisher is trusted, and whether the
    /// content is good, is decided by the store's quarantine gate.
    ///
    /// Errors: frame errors, `capsule_fields`, `capsule_manifest`, `capsule_format`,
    /// `capsule_section`, `bad_cell`, `bad_centroid`, `capsule_sig`, JSONL errors.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let payload = frame::decode(bytes, FrameKind::Skill, MAX_CAPSULE_BYTES as usize)?;
        let mut rd = FieldReader::new(payload);
        let mut f: Vec<&[u8]> = Vec::with_capacity(7);
        for _ in 0..7 {
            f.push(rd.field()?);
        }
        if !rd.done() {
            return Err(MeshError("capsule_fields"));
        }
        let manifest: Manifest =
            serde_json::from_slice(f[0]).map_err(|_| MeshError("capsule_manifest"))?;
        if manifest.format != FORMAT || manifest.sections.len() != 5 {
            return Err(MeshError("capsule_format"));
        }
        validate_name(&manifest.name)?;
        crate::config::validate_namespace_name(&manifest.namespace)?;
        for (i, s) in manifest.sections.iter().enumerate() {
            if digest(f[i + 1]) != *s {
                return Err(MeshError("capsule_section"));
            }
        }
        let publisher: [u8; 32] = parse_hex(&manifest.publisher_pubkey)?;
        let body_hash = crate::sha256(&[f[0], f[1], f[2], f[3], f[4], f[5]]);
        if !identity::verify(&publisher, Purpose::Skill, &body_hash, f[6]) {
            return Err(MeshError("capsule_sig"));
        }
        if !f[1].len().is_multiple_of(CELL_BYTES) {
            return Err(MeshError("bad_cell"));
        }
        let cells: Vec<Vec<u8>> = f[1].chunks(CELL_BYTES).map(|c| c.to_vec()).collect();
        if f[2].len() != cells.len() * CENTROID_DIM * 4 || manifest.cell_ids.len() != cells.len() {
            return Err(MeshError("bad_centroid"));
        }
        let mut centroids = Vec::with_capacity(cells.len());
        for chunk in f[2].chunks(CENTROID_DIM * 4) {
            let mut m = [0f32; CENTROID_DIM];
            for (j, b) in chunk.chunks(4).enumerate() {
                m[j] = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            }
            if m.iter().any(|v| !v.is_finite()) {
                return Err(MeshError("bad_centroid"));
            }
            centroids.push(m);
        }
        for (c, idh) in cells.iter().zip(&manifest.cell_ids) {
            if digest(c).sha256 != *idh {
                return Err(MeshError("capsule_section"));
            }
        }
        Ok(Self {
            claims: parse_jsonl(f[3])?,
            rows: parse_jsonl(f[4])?,
            heldout: parse_jsonl(f[5])?,
            manifest,
            cells,
            centroids,
            capsule_id: hex::encode(body_hash),
        })
    }

    /// Publisher key.
    pub fn publisher(&self) -> [u8; 32] {
        parse_hex(&self.manifest.publisher_pubkey).unwrap_or([0u8; 32])
    }
}
