// =============================================================================
// Security references in this file: CWE-345, NIST SI-7, CWE-400, CWE-770 (cited in the comments below).
//
// File: crates/nexus-proxy/src/mcp_nx/competence.rs
// Purpose: CAP-310 model-native tool-competence self-calibration. Each model slice
//          carries competence tags: the schema fingerprints (pinning::fingerprint) of
//          the tools it was trained on, plus the largest schema complexity it handles
//          untrained. For every tool the router would show, `decide` answers:
//            Native        the slice knows this tool (fingerprint tag) or the schema is
//                          simple enough for it;
//            MountAdapter  a trusted, signed `.nxskill` tool-adapter capsule (nexus-mesh
//                          format) is tagged for this exact fingerprint, so its micro-cells
//                          are mounted for the slice before the tool is offered;
//            Hide          no competence and no adapter: the tool is left out of the
//                          slice's phase-1 cards, so a small model cannot hallucinate a
//                          call to a tool it has never seen.
//          Capsule tag convention: `tool.<first 24 hex of the schema fingerprint>`.
// Inputs:  tool specs (untrusted server text), slice competence tags (local config),
//          `.nxskill` files (untrusted until their Ed25519 signature checks out and
//          the publisher is on the operator's trust list).
// Outputs: decisions, mounted adapter cell sets, filtered card lists.
// Security controls:
//   - CWE-345 / NIST SI-7: capsules are parsed by nexus-mesh (frame digest, section
//     digests, Ed25519 signature) and the publisher must be explicitly trusted.
//   - Fingerprints cover name + description + schema, so a rug-pulled tool no longer
//     matches the slice's training tag or the adapter tag (CAP-1333 interplay).
//   - CWE-400 / CWE-770: bounded index (MAX_SKILLS), bounded file size, bounded scan.
//   - Deny by default: an unknown complex tool is hidden, not guessed.
// Dependencies: nexus-mesh (signed .nxskill parser), sibling catalog/pinning modules.
// =============================================================================

use super::catalog::{ToolRegistry, ToolSpec};
use super::pinning::fingerprint;
use super::{McpNxError, Result};
use nexus_mesh::skill::Capsule;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Most indexed skill capsules.
pub const MAX_SKILLS: usize = 1024;
/// Largest capsule file read (matches the mesh cap).
pub const MAX_SKILL_FILE: u64 = 50 * 1024 * 1024;

/// Competence tag for a tool spec.
pub fn competence_tag(spec: &ToolSpec) -> String {
    format!("tool.{}", &fingerprint(spec)[..24])
}

/// Schema complexity: properties (recursively) + required fields + nesting depth.
pub fn complexity(spec: &ToolSpec) -> u32 {
    fn walk(v: &Value, depth: u32, acc: &mut u32, max_depth: &mut u32) {
        if depth > 32 {
            return;
        }
        *max_depth = (*max_depth).max(depth);
        if let Some(props) = v.get("properties").and_then(Value::as_object) {
            *acc += props.len() as u32;
            for p in props.values() {
                walk(p, depth + 1, acc, max_depth);
            }
        }
        if let Some(r) = v.get("required").and_then(Value::as_array) {
            *acc += r.len() as u32;
        }
        if let Some(items) = v.get("items") {
            walk(items, depth + 1, acc, max_depth);
        }
        for k in ["oneOf", "anyOf", "allOf"] {
            if let Some(arr) = v.get(k).and_then(Value::as_array) {
                *acc += 2 * arr.len() as u32;
                for a in arr {
                    walk(a, depth + 1, acc, max_depth);
                }
            }
        }
    }
    let (mut acc, mut d) = (0, 0);
    walk(&spec.input_schema, 0, &mut acc, &mut d);
    acc + 2 * d
}

/// One slice's competence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SliceCompetence {
    /// Fingerprint tags of tools it was trained on.
    pub tags: BTreeSet<String>,
    /// Largest complexity it may use untrained.
    pub max_untrained_complexity: u32,
}

/// Decision for one (slice, tool).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Competence {
    /// Offer as is.
    Native,
    /// Mount this capsule first.
    MountAdapter {
        /// Capsule content id.
        capsule_id: String,
    },
    /// Do not offer to this slice.
    Hide,
}

/// Index of trusted tool-adapter capsules by competence tag.
#[derive(Default)]
pub struct SkillIndex {
    by_tag: BTreeMap<String, Capsule>,
    trusted: BTreeSet<[u8; 32]>,
}

impl SkillIndex {
    /// New index trusting these publisher keys.
    pub fn new(trusted_publishers: &[[u8; 32]]) -> Self {
        Self {
            by_tag: BTreeMap::new(),
            trusted: trusted_publishers.iter().copied().collect(),
        }
    }

    /// Adds one capsule from bytes.
    ///
    /// # Errors
    /// `Integrity` (bad capsule/signature), `Refused` (untrusted publisher or no
    /// `tool.` tag), `Limit`.
    pub fn add(&mut self, bytes: &[u8]) -> Result<Vec<String>> {
        let c = Capsule::parse(bytes)
            .map_err(|e| McpNxError::Integrity(format!("nxskill: {}", e.0)))?;
        // SECURITY: integrity is not trust; the publisher must be on the operator list.
        if !self.trusted.contains(&c.publisher()) {
            return Err(McpNxError::Refused(
                "nxskill publisher is not trusted".into(),
            ));
        }
        let tags: Vec<String> = c
            .manifest
            .domain_tags
            .iter()
            .filter(|t| t.starts_with("tool."))
            .cloned()
            .collect();
        if tags.is_empty() {
            return Err(McpNxError::Refused(
                "nxskill has no tool.<fingerprint> tag".into(),
            ));
        }
        if self.by_tag.len() + tags.len() > MAX_SKILLS {
            return Err(McpNxError::Limit("skill index".into()));
        }
        for t in &tags {
            self.by_tag.insert(t.clone(), c.clone());
        }
        Ok(tags)
    }

    /// Loads every `*.nxskill` in `dir` (non-recursive); bad files are skipped and counted.
    pub fn load_dir(&mut self, dir: &Path) -> (usize, usize) {
        let (mut ok, mut bad) = (0, 0);
        let Ok(rd) = std::fs::read_dir(dir) else {
            return (0, 0);
        };
        for e in rd.flatten().take(MAX_SKILLS * 2) {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("nxskill") {
                continue;
            }
            // SECURITY: size check before reading (CWE-400); symlinks are not followed.
            let ok_file = std::fs::symlink_metadata(&p)
                .is_ok_and(|m| m.is_file() && m.len() <= MAX_SKILL_FILE);
            match ok_file
                .then(|| std::fs::read(&p).ok())
                .flatten()
                .map(|b| self.add(&b))
            {
                Some(Ok(_)) => ok += 1,
                _ => bad += 1,
            }
        }
        (ok, bad)
    }

    /// Capsule for a tag.
    pub fn get(&self, tag: &str) -> Option<&Capsule> {
        self.by_tag.get(tag)
    }
}

/// Per-slice competence and mounted adapters.
#[derive(Default)]
pub struct CompetenceMap {
    slices: BTreeMap<String, SliceCompetence>,
    mounted: BTreeMap<String, BTreeMap<String, usize>>,
}

/// What `calibrate` produced for one slice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Calibration {
    /// Tool ids offered as is.
    pub native: Vec<String>,
    /// Tool ids offered after mounting (tool id, capsule id).
    pub adapted: Vec<(String, String)>,
    /// Tool ids hidden from this slice.
    pub hidden: Vec<String>,
}

impl CompetenceMap {
    /// New, empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a slice's competence.
    pub fn set_slice(&mut self, slice: &str, c: SliceCompetence) {
        self.slices.insert(slice.to_string(), c);
    }

    /// Decides for one tool (unknown slices know nothing: deny by default).
    pub fn decide(&self, slice: &str, spec: &ToolSpec, skills: &SkillIndex) -> Competence {
        let c = self.slices.get(slice).cloned().unwrap_or_default();
        let tag = competence_tag(spec);
        if c.tags.contains(&tag) || complexity(spec) <= c.max_untrained_complexity {
            return Competence::Native;
        }
        match skills.get(&tag) {
            Some(cap) => Competence::MountAdapter {
                capsule_id: cap.capsule_id.clone(),
            },
            None => Competence::Hide,
        }
    }

    /// Calibrates a slice against the whole registry and mounts the needed adapters.
    pub fn calibrate(
        &mut self,
        slice: &str,
        reg: &ToolRegistry,
        skills: &SkillIndex,
    ) -> Calibration {
        let mut out = Calibration::default();
        for spec in reg.all() {
            match self.decide(slice, spec, skills) {
                Competence::Native => out.native.push(spec.id()),
                Competence::MountAdapter { capsule_id } => {
                    let cells = skills
                        .get(&competence_tag(spec))
                        .map_or(0, |c| c.cells.len());
                    self.mounted
                        .entry(slice.to_string())
                        .or_default()
                        .insert(capsule_id.clone(), cells);
                    out.adapted.push((spec.id(), capsule_id));
                }
                Competence::Hide => out.hidden.push(spec.id()),
            }
        }
        out
    }

    /// Capsules mounted for a slice (capsule id -> cell count).
    pub fn mounted(&self, slice: &str) -> BTreeMap<String, usize> {
        self.mounted.get(slice).cloned().unwrap_or_default()
    }

    /// Phase-1 card text for a slice: native + adapted tools only.
    pub fn cards_for(&self, cal: &Calibration, reg: &ToolRegistry) -> String {
        let mut ids: Vec<String> = cal.native.clone();
        ids.extend(cal.adapted.iter().map(|(t, _)| t.clone()));
        reg.phase1_cards(&ids)
    }
}
