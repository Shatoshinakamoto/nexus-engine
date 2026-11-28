// =============================================================================
// File: crates/nexus-detect/src/image_stores.rs
// Purpose: Read-only store readers for image-generation tools (`UNX-DET-14`,
//          page 04 section 3, page 06 sections 6 and 7): detect which image
//          tool's store layout a scanned root matches and map its model
//          folders to roles at trust level `guessed`.
// Inputs:  The `ScanReport` of an approved root (the same bounded scan the
//          detect pipeline already runs) and the folder tables of
//          `registry/unx-image-store-folders.json` (primary-source verified).
// Outputs: One hit per matching tool: the folders seen, their file counts and
//          their roles - every role at trust `guessed`, never `declared` or
//          `derived`.
// Trust boundary: A folder name suggests a role; it never proves one. Only
//          the scan's already-confined relative paths are inspected, so the
//          reader cannot escape the approved root (`CWE-22` by construction).
// Security controls:
//   - Read-only: the reader never moves, renames or opens a file; it reads
//     the scan report it is handed (page 04 principle: listing is not
//     touching).
//   - CWE-20: every role id is validated against the role registry at load
//     time; duplicate tool ids and duplicate folders per tool are refused.
//   - CWE-400: bounded tables (at most 16 tools, 64 folders per tool) and
//     bounded hits (only tools with evidence are reported).
//   - Declared extra folders (ComfyUI's `extra_model_paths.yaml`) are
//     reported as data only; declared paths are never followed outside the
//     scanned root.
// Dependencies: standard library + serde + the role registry.
// =============================================================================

//! Read-only image-tool store readers (`UNX-DET-14`): list stores with roles
//! at trust `guessed`; no file is moved.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::acquire::ScanReport;
use crate::record::Vocabulary;

/// The primary-source-verified folder tables.
pub const IMAGE_STORE_FOLDERS_JSON: &str =
    include_str!("../../../registry/unx-image-store-folders.json");

/// The trust level every role this reader reports carries (`UNX-DET-14`).
pub const STORE_TRUST: &str = "guessed";

/// Most tools the tables may hold and most folders per tool (`CWE-400`).
const MAX_TOOLS: usize = 16;
const MAX_FOLDERS_PER_TOOL: usize = 64;

/// One folder-to-role row, as stored in the registry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreFolder {
    /// Path relative to the scanned root, exactly as the tool creates it
    /// (for example `models/Stable-diffusion`).
    pub folder: String,
    /// Role ids from the role registry; may be empty (no role).
    pub roles: Vec<String>,
    /// Whether the folder holds weights (documentation only).
    #[serde(default)]
    pub weights: bool,
    /// Optional source note carried through to the served response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One tool's store layout table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreTool {
    /// Stable id (`comfyui`, `automatic1111-forge`, `swarmui`,
    /// `stability-matrix`, `invokeai`).
    pub tool: String,
    /// Display-safe name for responses.
    pub display_name: String,
    /// Folder rows relative to the scanned root.
    #[serde(default)]
    pub folders: Vec<StoreFolder>,
    /// Files whose presence marks this tool at the scan root.
    #[serde(default)]
    pub marker_files: Vec<String>,
    /// Source note (where the table was verified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The validated registry.
#[derive(Debug, Clone)]
pub struct ImageStoreRegistry {
    tools: Vec<StoreTool>,
}

/// One detected store, as served on the stores route.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ImageStoreHit {
    /// Stable tool id.
    pub tool: String,
    /// Display-safe name.
    pub display_name: String,
    /// Always `guessed` (`UNX-DET-14`): a folder name suggests a role.
    pub trust: &'static str,
    /// Folders of this tool that the scan saw, with counts and roles.
    pub folders_seen: Vec<StoreFolderSeen>,
    /// Total files across the folders seen.
    pub files_total: u64,
}

/// One folder of a detected store.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct StoreFolderSeen {
    /// The registry row's folder path (relative to the scanned root).
    pub folder: String,
    /// How many scanned files sit under it.
    pub files: u64,
    /// Roles at trust `guessed`; empty when the table maps no role.
    pub roles: Vec<String>,
    /// The row's source note, when one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl ImageStoreRegistry {
    /// Parses and validates the tables. Every role id must be in `roles`
    /// (`CWE-20`); duplicate tools and duplicate folders are refused; the
    /// tables are bounded (`CWE-400`).
    pub fn from_json(
        json: &str,
        roles: &std::collections::BTreeSet<String>,
    ) -> Result<Self, String> {
        let bad = |m: &str| format!("image store folders: {m}");
        let v: serde_json::Value = serde_json::from_str(json).map_err(|e| bad(&e.to_string()))?;
        let tools: Vec<StoreTool> =
            serde_json::from_value(v.get("tools").cloned().unwrap_or_default())
                .map_err(|e| bad(&e.to_string()))?;
        if tools.is_empty() {
            return Err(bad("no tools"));
        }
        if tools.len() > MAX_TOOLS {
            return Err(bad("too many tools"));
        }
        let mut seen_tools = std::collections::BTreeSet::new();
        for t in &tools {
            if t.tool.is_empty() || t.tool.len() > 64 {
                return Err(bad("tool id length"));
            }
            if !seen_tools.insert(t.tool.clone()) {
                return Err(bad(&format!("duplicate tool '{}'", t.tool)));
            }
            if t.display_name.is_empty() || t.display_name.chars().count() > 128 {
                return Err(bad("display name length"));
            }
            if t.folders.len() > MAX_FOLDERS_PER_TOOL {
                return Err(bad("too many folders"));
            }
            let mut seen_folders = std::collections::BTreeSet::new();
            for f in &t.folders {
                if f.folder.is_empty()
                    || f.folder.len() > 256
                    || f.folder.starts_with('/')
                    || f.folder.contains('\\')
                    || f.folder.split('/').any(|seg| seg == "." || seg == "..")
                {
                    return Err(bad(&format!("bad folder path in '{}'", t.tool)));
                }
                if !seen_folders.insert(f.folder.clone()) {
                    return Err(bad(&format!(
                        "duplicate folder '{}' in '{}'",
                        f.folder, t.tool
                    )));
                }
                for r in &f.roles {
                    if r.is_empty() || !roles.contains(r) {
                        return Err(bad(&format!("unknown role '{r}' in '{}'", t.tool)));
                    }
                }
            }
            for m in &t.marker_files {
                if m.is_empty()
                    || m.len() > 256
                    || m.starts_with('/')
                    || m.contains('\\')
                    || m.split('/').any(|seg| seg == "." || seg == "..")
                {
                    return Err(bad(&format!("bad marker file in '{}'", t.tool)));
                }
            }
        }
        Ok(Self { tools })
    }

    /// The built-in tables validated against the role registry.
    pub fn builtin() -> &'static Self {
        static BUILTIN: LazyLock<ImageStoreRegistry> = LazyLock::new(|| {
            ImageStoreRegistry::from_json(IMAGE_STORE_FOLDERS_JSON, &Vocabulary::builtin().roles())
                .expect("built-in image store folders validate")
        });
        &BUILTIN
    }

    /// The validated tool tables (for tests and callers that need the rows).
    pub fn tools(&self) -> &[StoreTool] {
        &self.tools
    }

    /// Detects which tool layouts a scan root matches. Read-only: it reads
    /// the scan report it is handed and touches nothing. A tool is reported
    /// when one of its marker files sits at the root or when at least one of
    /// its folders holds at least one scanned file. When the scan root is the
    /// tool's models folder itself (say `models/Stable-diffusion` scanned as
    /// `Stable-diffusion`), the first path segment is also dropped, so either
    /// root choice detects the same layout.
    pub fn detect(&self, scan: &ScanReport) -> Vec<ImageStoreHit> {
        // Bucket every scanned file by its top-level directory prefix once.
        let mut by_prefix: BTreeMap<String, u64> = BTreeMap::new();
        for f in &scan.files {
            let rel = f.relative.to_string_lossy().replace('\\', "/");
            for seg in 1..=rel.split('/').count() {
                let prefix = rel.split('/').take(seg).collect::<Vec<_>>().join("/");
                *by_prefix.entry(prefix).or_insert(0) += 1;
            }
        }
        let mut hits = Vec::new();
        for t in &self.tools {
            let mut folders_seen = Vec::new();
            for row in &t.folders {
                let direct = by_prefix.get(&row.folder).copied().unwrap_or(0);
                let without_root = row.folder.split_once('/').map(|(_, rest)| rest);
                let inner = without_root
                    .and_then(|rest| by_prefix.get(rest).copied())
                    .unwrap_or(0);
                let files = direct.max(inner);
                if files > 0 {
                    folders_seen.push(StoreFolderSeen {
                        folder: row.folder.clone(),
                        files,
                        roles: row.roles.clone(),
                        note: row.note.clone(),
                    });
                }
            }
            let marker = scan.files.iter().any(|f| {
                t.marker_files
                    .iter()
                    .any(|m| f.relative.to_string_lossy().replace('\\', "/") == *m)
            });
            if folders_seen.is_empty() && !marker {
                continue;
            }
            let files_total = folders_seen.iter().map(|f| f.files).sum();
            hits.push(ImageStoreHit {
                tool: t.tool.clone(),
                display_name: t.display_name.clone(),
                trust: STORE_TRUST,
                folders_seen,
                files_total,
            });
        }
        hits
    }
}

// -----------------------------------------------------------------------------
// Tests: table conformance against the real registries, detection over
// synthetic scans, and the read-only guarantees (`UNX-DET-14`).
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acquire::ScannedFile;
    use std::path::PathBuf;

    #[test]
    fn builtin_tables_validate_against_the_role_registry() {
        let registry = ImageStoreRegistry::builtin();
        let ids: Vec<&str> = registry.tools().iter().map(|t| t.tool.as_str()).collect();
        for expected in [
            "comfyui",
            "automatic1111-forge",
            "swarmui",
            "stability-matrix",
            "invokeai",
        ] {
            assert!(
                ids.contains(&expected),
                "missing tool {expected} in {ids:?}"
            );
        }
        // InvokeAI has no folder table: its roles live in its own DB.
        let invoke = registry
            .tools()
            .iter()
            .find(|t| t.tool == "invokeai")
            .unwrap();
        assert!(invoke.folders.is_empty());
        assert!(invoke.marker_files.contains(&"invokeai.yaml".to_string()));
    }

    fn scan_with(dirs: &[&str]) -> ScanReport {
        ScanReport {
            files: dirs
                .iter()
                .map(|d| ScannedFile {
                    relative: PathBuf::from(format!("{d}/weights.safetensors")),
                    len: 8,
                })
                .collect(),
            skipped: Vec::new(),
            truncated: false,
            timed_out: false,
        }
    }

    #[test]
    fn detect_reports_the_matching_tool_with_guessed_roles() {
        let registry = ImageStoreRegistry::builtin();
        let scan = scan_with(&["models/Stable-diffusion", "models/Lora"]);
        let hits = registry.detect(&scan);
        let hit = hits
            .iter()
            .find(|h| h.tool == "automatic1111-forge")
            .expect("a1111 hit");
        assert_eq!(hit.trust, "guessed");
        let mut names: Vec<&str> = hit.folders_seen.iter().map(|f| f.folder.as_str()).collect();
        names.sort();
        assert_eq!(names, ["models/Lora", "models/Stable-diffusion"]);
        let lora = hit
            .folders_seen
            .iter()
            .find(|f| f.folder == "models/Lora")
            .unwrap();
        assert_eq!(lora.roles, vec!["lora"]);
        assert_eq!(lora.files, 1);
        // No other tool matches this layout.
        assert!(hits.iter().all(|h| h.tool != "swarmui"));
    }

    #[test]
    fn detect_matches_when_the_root_is_the_models_folder() {
        let registry = ImageStoreRegistry::builtin();
        // The user pointed the scanner at the A1111 models folder itself.
        let scan = scan_with(&["Stable-diffusion", "VAE"]);
        let hits = registry.detect(&scan);
        assert!(
            hits.iter().any(|h| h.tool == "automatic1111-forge"),
            "{hits:?}"
        );
        // And at SwarmUI's Models folder.
        let scan2 = scan_with(&["Stable-Diffusion", "controlnet"]);
        let hits2 = registry.detect(&scan2);
        assert!(hits2.iter().any(|h| h.tool == "swarmui"), "{hits2:?}");
    }

    #[test]
    fn detect_uses_marker_files_for_tools_without_folder_tables() {
        let registry = ImageStoreRegistry::builtin();
        let scan = scan_with(&["models"]);
        let hits = registry.detect(&scan);
        // A bare models folder matches nothing by name...
        assert!(hits.is_empty(), "{hits:?}");
        // ...but an invokeai.yaml marker marks the tool with no folders.
        let mut with_marker = scan_with(&["models"]);
        with_marker.files.push(ScannedFile {
            relative: PathBuf::from("invokeai.yaml"),
            len: 16,
        });
        let hits2 = registry.detect(&with_marker);
        let hit = hits2
            .iter()
            .find(|h| h.tool == "invokeai")
            .expect("marker hit");
        assert!(hit.folders_seen.is_empty());
        assert_eq!(hit.trust, "guessed");
    }

    #[test]
    fn empty_and_foreign_scans_match_nothing() {
        let registry = ImageStoreRegistry::builtin();
        assert!(registry.detect(&scan_with(&[])).is_empty());
        assert!(registry
            .detect(&scan_with(&["ollama/blobs", "huggingface/hub"]))
            .is_empty());
    }

    #[test]
    fn from_json_refuses_unknown_roles_and_duplicates() {
        let roles: std::collections::BTreeSet<String> = ["lora".to_string()].into();
        let base = r#"{"tools":[{"tool":"t","display_name":"T","folders":[{"folder":"x","roles":["lora"]}]}]}"#;
        assert!(ImageStoreRegistry::from_json(base, &roles).is_ok());

        let bad_role = r#"{"tools":[{"tool":"t","display_name":"T","folders":[{"folder":"x","roles":["nope"]}]}]}"#;
        assert!(ImageStoreRegistry::from_json(bad_role, &roles).is_err());

        let dup_tool =
            r#"{"tools":[{"tool":"t","display_name":"T"},{"tool":"t","display_name":"T2"}]}"#;
        assert!(ImageStoreRegistry::from_json(dup_tool, &roles).is_err());

        let dup_folder = r#"{"tools":[{"tool":"t","display_name":"T","folders":[{"folder":"x","roles":["lora"]},{"folder":"x","roles":["lora"]}]}]}"#;
        assert!(ImageStoreRegistry::from_json(dup_folder, &roles).is_err());

        let traversal = r#"{"tools":[{"tool":"t","display_name":"T","folders":[{"folder":"../x","roles":["lora"]}]}]}"#;
        assert!(ImageStoreRegistry::from_json(traversal, &roles).is_err());
    }

    #[test]
    fn roles_match_the_comfyui_table_family() {
        // Cross-table consistency: every role this reader reports is one the
        // UNX-TAX-09 ComfyUI table also uses, so a folder maps the same role
        // on both tables (checked at the registry JSON level).
        let registry = ImageStoreRegistry::builtin();
        let eco: serde_json::Value =
            serde_json::from_str(crate::image_ecosystem::IMAGE_ECOSYSTEMS_JSON)
                .expect("ecosystem registry parses");
        let eco_roles: std::collections::BTreeSet<String> = eco["comfyui_folders"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|f| f["roles"].as_array().unwrap().iter().cloned())
            .filter_map(|r| r.as_str().map(str::to_string))
            .collect();
        for t in registry.tools() {
            for f in &t.folders {
                for r in &f.roles {
                    assert!(
                        eco_roles.contains(r),
                        "role '{r}' on '{}' is not in the ComfyUI table family",
                        t.tool
                    );
                }
            }
        }
    }
}
