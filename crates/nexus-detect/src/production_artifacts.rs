// =============================================================================
// File: crates/nexus-detect/src/production_artifacts.rs
// Purpose: Recognition of production artefacts by name and folder shape
//          (`UNX-FMT-18`, page 02 section 3.9) for the kinds the earlier
//          rounds did not cover: RVC `.pth` + `.index` voice pairs and
//          trainer checkpoint folders (Hugging Face `Trainer` /
//          `accelerate` shape). Everything is recognised read-only from the
//          bounded scan the stores route already runs - no file is opened
//          and no byte of a pickle is ever read in a trusted process.
// Security controls:
//   - The input is the scan's `(relative path, len)` pairs; this module has
//     no file-I/O at all, so checkpoint pickles (S2) are never opened here.
//   - Both recognised kinds are `SafetyClass::S2` (the RVC `.pth` is a
//     pickle archive and its faiss `.index` stays S2 until its parser is
//     reviewed under `UNX-SR-03`); the guidance names the sandbox rule.
//   - `CWE-400`: bounded input - at most `MAX_SCAN_ENTRIES` entries are
//     considered, at most `MAX_MEMBERS` members are listed per artefact,
//     and paths are capped in length before matching.
// Dependencies: `serde`, `std::path`; no I/O, no regex.
// =============================================================================

use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::registry::SafetyClass;

/// Maximum scan entries considered (`CWE-400`); the scan itself is bounded.
pub const MAX_SCAN_ENTRIES: usize = 10_000;

/// Maximum members listed per artefact (`CWE-400`).
pub const MAX_MEMBERS: usize = 64;

/// Maximum path length matched (`CWE-400`).
const MAX_PATH_LEN: usize = 1024;

/// Trainer checkpoint markers (Hugging Face `Trainer` / `accelerate`):
/// a `checkpoint-<step>` folder holding at least two of these is a training
/// checkpoint. Marker names are matched case-insensitively on the file name.
const TRAINER_CHECKPOINT_MARKERS: &[&str] = &[
    "optimizer.pt",
    "scheduler.pt",
    "trainer_state.json",
    "rng_state.pth",
    "training_args.bin",
];

const MIN_CHECKPOINT_MARKERS: usize = 2;

/// One recognised production artefact (`UNX-FMT-18`): kind, role, safety
/// class, its members as display-safe relative paths, and the guidance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProductionArtefact {
    /// `rvc-voice-pair` | `trainer-checkpoint`.
    pub kind: &'static str,
    /// The page 04 role: `voice-conversion` | `training-checkpoint`.
    pub role: &'static str,
    /// Both kinds are S2: pickles are never opened in a trusted process.
    pub safety_class: SafetyClass,
    /// Display-safe relative paths of the members (bounded).
    pub members: Vec<String>,
    /// Fixed guidance naming the sandbox rule.
    pub guidance: &'static str,
}

/// Recognises production artefacts in a bounded scan (`UNX-FMT-18`). The
/// scan entries are `(relative path, len)` pairs from
/// `nexus_detect::acquire::scan_root` (or any equivalent listing); nothing
/// is opened, moved or read. Recognition is purely by name and folder shape:
///
/// - **RVC voice pair**: a `.pth` with a same-stem `.index` sibling is the
///   Retrieval-based Voice Conversion artefact (weights pickle + faiss
///   index). Reported once per pair, S2, role `voice-conversion`.
/// - **Trainer checkpoint folder**: a `checkpoint-<digits>` folder holding
///   at least two trainer markers (`optimizer.pt`, `scheduler.pt`,
///   `trainer_state.json`, `rng_state.pth`, `training_args.bin`). Reported
///   once per folder with its members listed, S2, role
///   `training-checkpoint`.
///
/// A `.pth` inside a recognised checkpoint folder belongs to that folder
/// and is never additionally paired as RVC.
pub fn recognize_artefacts(scan: &[(PathBuf, u64)]) -> Vec<ProductionArtefact> {
    let _ = scan
        .len()
        .min(MAX_SCAN_ENTRIES); // bound acknowledged; slices below honour it
    let entries: Vec<&(PathBuf, u64)> = scan.iter().take(MAX_SCAN_ENTRIES).collect();

    // Group by parent directory (case-sensitive path, marker names
    // case-insensitive) for the checkpoint folders.
    let mut by_dir: BTreeMap<PathBuf, Vec<(String, String)>> = BTreeMap::new();
    for (path, _len) in &entries {
        let rel = path.to_string_lossy().replace('\\', "/");
        if rel.len() > MAX_PATH_LEN || rel.is_empty() {
            continue;
        }
        let parent = path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(PathBuf::new);
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lower = file_name.to_ascii_lowercase();
        by_dir
            .entry(parent)
            .or_default()
            .push((file_name, lower));
    }

    // Trainer checkpoint folders.
    let mut checkpoint_dirs: Vec<PathBuf> = Vec::new();
    for (dir, files) in &by_dir {
        let is_checkpoint = dir
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| {
                let lower = n.to_ascii_lowercase();
                lower.starts_with("checkpoint-")
                    && lower["checkpoint-".len()..]
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                    && lower.len() > "checkpoint-".len()
            })
            .unwrap_or(false);
        if !is_checkpoint {
            continue;
        }
        let hits = files
            .iter()
            .filter(|(_, lower)| {
                TRAINER_CHECKPOINT_MARKERS
                    .iter()
                    .any(|m| lower == m)
            })
            .count();
        if hits >= MIN_CHECKPOINT_MARKERS {
            checkpoint_dirs.push(dir.clone());
        }
    }

    let mut out: Vec<ProductionArtefact> = Vec::new();
    for dir in &checkpoint_dirs {
        let mut members: Vec<String> = by_dir
            .get(dir)
            .map(|files| {
                files
                    .iter()
                    .map(|(name, _)| {
                        dir.join(name).to_string_lossy().replace('\\', "/")
                    })
                    .collect()
            })
            .unwrap_or_default();
        members.sort();
        members.truncate(MAX_MEMBERS);
        out.push(ProductionArtefact {
            kind: "trainer-checkpoint",
            role: "training-checkpoint",
            safety_class: SafetyClass::S2,
            members,
            guidance: "Trainer checkpoint folders contain optimizer and RNG pickles (S2). \
                       They are recognised by name only and are never opened in a trusted \
                       process; resume uses them only in the sandboxed converter (UNX-SEC-03).",
        });
    }

    // RVC voice pairs: `.pth` with a same-stem `.index`, excluding members
    // of recognised checkpoint folders.
    let mut pth_stems: BTreeMap<String, String> = BTreeMap::new();
    for (path, _len) in &entries {
        if checkpoint_dirs.iter().any(|d| path.starts_with(d)) {
            continue;
        }
        let rel = path.to_string_lossy().replace('\\', "/");
        if rel.len() > MAX_PATH_LEN {
            continue;
        }
        let lower = rel.to_ascii_lowercase();
        if let Some(stem) = lower.strip_suffix(".pth") {
            pth_stems
                .entry(stem.to_string())
                .or_insert(rel);
        }
    }
    let mut paired_stems: Vec<String> = Vec::new();
    for (path, _len) in &entries {
        if checkpoint_dirs.iter().any(|d| path.starts_with(d)) {
            continue;
        }
        let rel = path.to_string_lossy().replace('\\', "/");
        if rel.len() > MAX_PATH_LEN {
            continue;
        }
        let lower = rel.to_ascii_lowercase();
        if let Some(stem) = lower.strip_suffix(".index") {
            if let Some(pth_rel) = pth_stems.get(stem) {
                paired_stems.push(stem.to_string());
                let mut members = vec![pth_rel.clone(), rel.clone()];
                members.sort();
                members.truncate(MAX_MEMBERS);
                out.push(ProductionArtefact {
                    kind: "rvc-voice-pair",
                    role: "voice-conversion",
                    safety_class: SafetyClass::S2,
                    members,
                    guidance: "An RVC .pth is a PyTorch pickle archive (S2) and its faiss \
                               .index stays S2 until its parser is reviewed (UNX-SR-03). \
                               They are never opened in a trusted process; the store accepts \
                               them only after sandbox conversion to safetensors \
                               (page 08, section 6).",
                });
            }
        }
    }
    let _ = paired_stems.len(); // pairing is reported per `.index` found

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(rel: &str) -> PathBuf {
        PathBuf::from(rel)
    }

    #[test]
    fn rvc_pairs_are_recognized_and_lone_pth_files_are_not() {
        let scan = vec![
            (p("voices/singer.pth"), 1_000),
            (p("voices/singer.index"), 2_000),
            (p("voices/other.pth"), 1_000),
            (p("voices/model.gguf"), 5_000),
        ];
        let out = recognize_artefacts(&scan);
        assert_eq!(out.len(), 1, "only the paired stem is reported: {:?}", out);
        let a = &out[0];
        assert_eq!(a.kind, "rvc-voice-pair");
        assert_eq!(a.role, "voice-conversion");
        assert_eq!(a.safety_class, SafetyClass::S2);
        assert_eq!(a.members, vec!["voices/singer.index", "voices/singer.pth"]);
        assert!(a.guidance.contains("never opened"));
        // Case-insensitive pairing.
        let scan = vec![(p("v/A.PTH"), 1), (p("v/a.Index"), 1)];
        assert_eq!(recognize_artefacts(&scan).len(), 1);
    }

    #[test]
    fn trainer_checkpoints_are_recognized_by_two_or_more_markers() {
        let scan = vec![
            (p("run/checkpoint-150/optimizer.pt"), 10),
            (p("run/checkpoint-150/scheduler.pt"), 10),
            (p("run/checkpoint-150/trainer_state.json"), 10),
            (p("run/checkpoint-150/model.safetensors"), 10),
            // One marker only: not a recognised checkpoint.
            (p("run/checkpoint-200/trainer_state.json"), 10),
            // Not a checkpoint-* name.
            (p("run/optimizer.pt"), 10),
            (p("run/scheduler.pt"), 10),
        ];
        let out = recognize_artefacts(&scan);
        assert_eq!(out.len(), 1, "only checkpoint-150 qualifies: {:?}", out);
        let a = &out[0];
        assert_eq!(a.kind, "trainer-checkpoint");
        assert_eq!(a.role, "training-checkpoint");
        assert_eq!(a.safety_class, SafetyClass::S2);
        assert_eq!(
            a.members,
            vec![
                "run/checkpoint-150/model.safetensors",
                "run/checkpoint-150/optimizer.pt",
                "run/checkpoint-150/scheduler.pt",
                "run/checkpoint-150/trainer_state.json",
            ]
        );
        assert!(a.guidance.contains("never opened in a trusted process"));
        // Marker matching is case-insensitive on the file name.
        let scan = vec![
            (p("run/checkpoint-9/Optimizer.PT"), 10),
            (p("run/checkpoint-9/TRAINER_STATE.JSON"), 10),
        ];
        assert_eq!(recognize_artefacts(&scan).len(), 1);
    }

    #[test]
    fn checkpoint_members_are_never_paired_as_rvc() {
        let scan = vec![
            (p("run/checkpoint-150/optimizer.pt"), 10),
            (p("run/checkpoint-150/scheduler.pt"), 10),
            (p("run/checkpoint-150/voice.index"), 10),
        ];
        let out = recognize_artefacts(&scan);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, "trainer-checkpoint", "no RVC pairing inside a checkpoint folder");
    }

    #[test]
    fn empty_and_hostile_scans_are_bounded_and_harmless() {
        assert!(recognize_artefacts(&[]).is_empty());
        // Long paths are skipped, not matched.
        let long = "a".repeat(2000);
        let scan = vec![(p(&format!("{long}.pth")), 1), (p(&format!("{long}.index")), 1)];
        assert!(recognize_artefacts(&scan).is_empty());
        // More entries than the cap: the cap holds, nothing panics.
        let big: Vec<(PathBuf, u64)> = (0..MAX_SCAN_ENTRIES + 10)
            .map(|i| (p(&format!("f{}.pth", i)), 1))
            .collect();
        assert!(recognize_artefacts(&big).len() <= MAX_SCAN_ENTRIES / 2);
        // All output members are display-safe relative paths with no
        // backslashes (normalised).
        let scan = vec![(p("voices/x.pth"), 1), (p("voices/x.index"), 1)];
        for a in recognize_artefacts(&scan) {
            for m in &a.members {
                assert!(!m.contains('\\'));
            }
        }
    }
}
