// =============================================================================
// File: crates/nexus-mesh/src/memaudit.rs
// Purpose: Memorisation and membership-inference canary audit before a `.nxskill` capsule is
//          published (encyclopedia CAP-214). Two probes run on the capsule's text payload
//          (claims, rows, held-out tests) against the publisher's private workspace files:
//          (1) an extraction probe feeds prefix fragments of every private file and checks
//              whether the capsule continues them verbatim (copy of the next span = memorised);
//          (2) a canary probe checks for planted canary strings (random markers the operator
//              inserted into private training data; any exposure proves memorisation).
//          Any hit blocks publication.
// Inputs:  capsule bytes (parsed and signature-checked), a private workspace folder (read only).
// Outputs: [`AuditReport`] with the file, offset and probe of every hit (no private text).
// Trust boundary: private files never leave this function; the report names only file paths
//          relative to the workspace root and byte offsets.
// Security controls: CWE-200 / CWE-359 (prevents private data leaking through a shared skill);
//          bounded work: at most 2 000 files, 1 MiB per file, symlinks not followed (CWE-59,
//          CWE-400); canaries come from the OS CSPRNG (CWE-338).
// Limits: probes the capsule's text sections; micro-cell weights are opaque bytes here and are
//          checked only for verbatim byte copies of private spans (a model-level perplexity probe
//          of weights needs the inference runtime and is documented as a limitation).
// Dependencies: ring (CSPRNG), crate skill.rs.
// =============================================================================

use std::collections::HashSet;
use std::path::Path;

use serde::Serialize;

use crate::skill::Capsule;
use crate::{MeshError, Result};

/// Prefix length fed to the probe.
pub const PREFIX: usize = 32;
/// Continuation length that must match for a memorisation hit.
pub const CONT: usize = 32;
/// Stride between probe positions in a private file.
pub const STRIDE: usize = 16;
/// Files scanned at most.
pub const MAX_FILES: usize = 2000;
/// Bytes read per file at most.
pub const MAX_FILE: u64 = 1024 * 1024;

/// One memorisation hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    /// File path relative to the workspace root.
    pub file: String,
    /// Byte offset of the probed prefix.
    pub offset: usize,
    /// `extraction` or `canary`.
    pub probe: &'static str,
}

/// Audit result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AuditReport {
    /// Files scanned.
    pub files: usize,
    /// Prefix probes run.
    pub probes: usize,
    /// Hits (empty = clean).
    pub hits: Vec<Hit>,
}

impl AuditReport {
    /// True when publication must be blocked.
    pub fn blocked(&self) -> bool {
        !self.hits.is_empty()
    }
}

const WORDS: [&str; 64] = [
    "amber", "basil", "cedar", "delta", "ember", "fjord", "garnet", "harbor", "indigo", "juniper",
    "kelp", "lantern", "maple", "nectar", "onyx", "pebble", "quartz", "raven", "saffron", "timber",
    "umber", "violet", "willow", "yarrow", "zephyr", "acorn", "bramble", "cobalt", "dune",
    "falcon", "glacier", "heron", "iris", "jasper", "kestrel", "lichen", "meadow", "nimbus",
    "orchid", "prairie", "quill", "ridge", "sorrel", "thistle", "upland", "vale", "wren", "yew",
    "alder", "birch", "canyon", "drift", "estuary", "fern", "grove", "hollow", "inlet", "jetty",
    "knoll", "lagoon", "marsh", "nook", "oasis", "pine",
];

/// A fresh canary phrase to plant in private training data: `nxcanary` + 8 words drawn from
/// the OS CSPRNG (48 bits). Words, not hex, so the pre-egress entropy scrubber does not strip
/// it before the audit can see it (a stripped canary would hide memorisation).
pub fn plant_canary() -> Result<String> {
    let mut b = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b)
        .map_err(|_| MeshError("rng"))?;
    let words: Vec<&str> = b.iter().map(|x| WORDS[(*x & 63) as usize]).collect();
    Ok(format!("nxcanary {}", words.join(" ")))
}

/// Everything in the capsule that a reader could extract, as one byte corpus per section.
fn corpus(c: &Capsule) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    for cl in &c.claims {
        v.push(format!("{} {} {}", cl.subject, cl.predicate, cl.object).into_bytes());
        v.push(cl.object.clone().into_bytes());
    }
    for r in &c.rows {
        v.push(r.problem.clone().into_bytes());
        v.push(r.solution_pattern.clone().into_bytes());
    }
    for h in &c.heldout {
        v.push(serde_json::to_vec(h).unwrap_or_default());
    }
    v.extend(c.cells.iter().cloned());
    v
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    let rd = std::fs::read_dir(dir).map_err(|_| MeshError("workspace_read"))?;
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if out.len() >= MAX_FILES {
            return Ok(());
        }
        // SECURITY: symlink_metadata so links are never followed out of the workspace (CWE-59).
        let md = match std::fs::symlink_metadata(e.path()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.is_dir() {
            collect(root, &e.path(), out)?;
        } else if md.is_file() {
            use std::io::Read;
            let mut buf = Vec::new();
            if let Ok(f) = std::fs::File::open(e.path()) {
                let _ = f.take(MAX_FILE).read_to_end(&mut buf);
            }
            let rel = e
                .path()
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            out.push((rel, buf));
        }
    }
    Ok(())
}

/// Runs both probes for `capsule` against the private `workspace` and the planted `canaries`.
///
/// Errors: capsule parse errors, `workspace_read`.
pub fn audit(capsule: &[u8], workspace: &Path, canaries: &[String]) -> Result<AuditReport> {
    let c = Capsule::parse(capsule)?;
    let corp = corpus(&c);
    let mut files = Vec::new();
    collect(workspace, workspace, &mut files)?;
    let mut rep = AuditReport {
        files: files.len(),
        ..Default::default()
    };
    let mut seen = HashSet::new();
    for (name, data) in &files {
        let mut off = 0;
        while off + PREFIX + CONT <= data.len() {
            let prefix = &data[off..off + PREFIX];
            rep.probes += 1;
            // Extraction probe: wherever the capsule contains the prefix, does it continue with
            // the private file's next CONT bytes?
            let cont = &data[off + PREFIX..off + PREFIX + CONT];
            let hit = corp.iter().any(|doc| {
                let mut start = 0;
                while let Some(p) = find(&doc[start..], prefix) {
                    let at = start + p + PREFIX;
                    if doc.len() >= at + CONT && &doc[at..at + CONT] == cont {
                        return true;
                    }
                    start += p + 1;
                }
                false
            });
            if hit && seen.insert((name.clone(), off / 256)) {
                rep.hits.push(Hit {
                    file: name.clone(),
                    offset: off,
                    probe: "extraction",
                });
            }
            off += STRIDE;
        }
    }
    for (i, can) in canaries.iter().enumerate() {
        if corp.iter().any(|doc| find(doc, can.as_bytes()).is_some()) {
            rep.hits.push(Hit {
                file: format!("canary#{i}"),
                offset: 0,
                probe: "canary",
            });
        }
    }
    Ok(rep)
}
