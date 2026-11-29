//! LM Studio model discovery (mock audit MA-27).
//!
//! Purpose: LM Studio keeps downloaded models as plain files under `<models>/<publisher>/<repository>/`: GGUF files
//! (plus `mmproj-*.gguf` vision projectors) or Hugging Face safetensors folders (MLX builds on macOS). This module finds
//! them so convert and fuse can use them like Ollama models, without copying anything.
//!
//! Inputs: the LM Studio models folder (explicit, `LMSTUDIO_MODELS`, `~/.lmstudio/models`, or the older
//! `~/.cache/lm-studio/models`). Output: a list of [`LmStudioModel`] entries.
//!
//! Trust boundary: the folder is user-writable data. Security controls: the walk is exactly two levels deep below the
//! root and never follows symbolic links or junctions (CWE-59, CWE-22); at most [`MAX_ENTRIES`] directory entries are
//! read (CWE-400); only the first 4 bytes of a file are read to recognise GGUF; nothing is executed or deserialised.
//!
//! Dependencies: standard library and `serde` (already used by the crate).

use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Upper bound on directory entries visited in one scan (CWE-400).
pub const MAX_ENTRIES: usize = 100_000;

/// What an LM Studio file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LmStudioKind {
    /// A GGUF language model (convertible).
    Gguf,
    /// A GGUF vision projector (`mmproj-*`); it is not a language model on its own.
    Projector,
    /// A Hugging Face safetensors folder (`config.json` + `*.safetensors`).
    SafetensorsDir,
}

/// One model found in the LM Studio folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LmStudioModel {
    /// `publisher/repository/file` for GGUF, `publisher/repository` for a safetensors folder.
    pub id: String,
    /// The file (GGUF) or folder (safetensors) to give to the converter.
    pub path: PathBuf,
    pub kind: LmStudioKind,
    /// Total bytes of the model files.
    pub size_bytes: u64,
}

/// Finds the LM Studio models folder: `override_dir`, then `LMSTUDIO_MODELS`, then `~/.lmstudio/models`, then
/// `~/.cache/lm-studio/models` (`HOME` or `USERPROFILE`). Returns `None` when none exists.
pub fn discover_lmstudio_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(d) = override_dir {
        candidates.push(d.to_path_buf());
    }
    if let Ok(d) = std::env::var("LMSTUDIO_MODELS") {
        candidates.push(PathBuf::from(d));
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        candidates.push(PathBuf::from(&home).join(".lmstudio").join("models"));
        candidates.push(
            PathBuf::from(&home)
                .join(".cache")
                .join("lm-studio")
                .join("models"),
        );
    }
    candidates.into_iter().find(|p| is_real_dir(p))
}

/// `true` for a directory that is not a symbolic link (or junction) itself.
fn is_real_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}

fn is_real_file(p: &Path) -> Option<u64> {
    fs::symlink_metadata(p)
        .ok()
        .filter(|m| m.is_file() && !m.file_type().is_symlink())
        .map(|m| m.len())
}

fn has_gguf_magic(p: &Path) -> bool {
    let mut magic = [0u8; 4];
    fs::File::open(p)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && &magic == b"GGUF"
}

fn sorted_children(dir: &Path, budget: &mut usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            let name = e.file_name();
            if name.to_str().is_some_and(|n| !n.starts_with('.')) {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

/// Lists LM Studio models under `root` (`<root>/<publisher>/<repository>/...`).
///
/// # Security
/// Two fixed levels, no link following, bounded entry count, magic-byte check only (see the module notes).
pub fn list_lmstudio_models(root: &Path) -> Result<Vec<LmStudioModel>> {
    let mut out = Vec::new();
    let mut budget = MAX_ENTRIES;
    for publisher in sorted_children(root, &mut budget) {
        if !is_real_dir(&publisher) {
            continue;
        }
        for repo in sorted_children(&publisher, &mut budget) {
            if !is_real_dir(&repo) {
                continue;
            }
            let prefix = format!(
                "{}/{}",
                publisher.file_name().unwrap_or_default().to_string_lossy(),
                repo.file_name().unwrap_or_default().to_string_lossy()
            );
            let files = sorted_children(&repo, &mut budget);
            let mut st_bytes = 0u64;
            let mut has_config = false;
            for f in &files {
                let Some(len) = is_real_file(f) else { continue };
                let name = f
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".gguf") && has_gguf_magic(f) {
                    let kind = if lower.starts_with("mmproj") {
                        LmStudioKind::Projector
                    } else {
                        LmStudioKind::Gguf
                    };
                    out.push(LmStudioModel {
                        id: format!("{prefix}/{name}"),
                        path: f.clone(),
                        kind,
                        size_bytes: len,
                    });
                } else if lower.ends_with(".safetensors") {
                    st_bytes = st_bytes.saturating_add(len);
                } else if lower == "config.json" {
                    has_config = true;
                }
            }
            if has_config && st_bytes > 0 {
                out.push(LmStudioModel {
                    id: prefix,
                    path: repo.clone(),
                    kind: LmStudioKind::SafetensorsDir,
                    size_bytes: st_bytes,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MA-27: GGUF files, projectors and safetensors folders are found; other files and deeper levels are ignored.
    #[test]
    fn finds_gguf_projectors_and_safetensors_folders() {
        let root = std::env::temp_dir().join(format!("nexus-lms-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let repo = root.join("lmstudio-community").join("Qwen3-4B-GGUF");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("Qwen3-4B-Q4_K_M.gguf"), b"GGUF....").unwrap();
        fs::write(repo.join("mmproj-model-f16.gguf"), b"GGUF....").unwrap();
        fs::write(repo.join("fake.gguf"), b"nope").unwrap();
        fs::write(repo.join("README.md"), b"x").unwrap();
        let st = root.join("mlx-community").join("SmolLM2");
        fs::create_dir_all(st.join("deeper")).unwrap();
        fs::write(st.join("config.json"), b"{}").unwrap();
        fs::write(st.join("model.safetensors"), b"12345").unwrap();
        fs::write(st.join("deeper").join("x.gguf"), b"GGUF").unwrap();
        let got: Vec<_> = list_lmstudio_models(&root)
            .unwrap()
            .into_iter()
            .map(|m| (m.id, m.kind))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "lmstudio-community/Qwen3-4B-GGUF/Qwen3-4B-Q4_K_M.gguf".to_string(),
                    LmStudioKind::Gguf
                ),
                (
                    "lmstudio-community/Qwen3-4B-GGUF/mmproj-model-f16.gguf".to_string(),
                    LmStudioKind::Projector
                ),
                (
                    "mlx-community/SmolLM2".to_string(),
                    LmStudioKind::SafetensorsDir
                ),
            ]
        );
        assert_eq!(
            discover_lmstudio_dir(Some(&root)).as_deref(),
            Some(root.as_path())
        );
        let _ = fs::remove_dir_all(&root);
    }
}
