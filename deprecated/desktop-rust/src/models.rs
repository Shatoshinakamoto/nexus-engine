// =============================================================================
// File: deprecated/desktop-rust/src/models.rs
// Purpose: Pure-std model discovery and format classification for the Tauri
//          shell — the Rust twin of deprecated/desktop-electron/src/lib/model-registry.js.
//          No external crates, so `cargo test` here has no network dependency.
// Scope: F-30 (Model discovery and catalog) — see docs/features/desktop-app.md
// Status: SCAFFOLD — mirrors the JavaScript behaviour; not yet wired into the UI.
// Security: read-only, never follows symlinks, bounded depth and entry count.
// =============================================================================

use std::fs;
use std::path::{Path, PathBuf};

/// Canonical container formats the engine understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Gguf,
    Safetensors,
    NexusTernary,
    NxmV2,
    Onnx,
    Pytorch,
    Numpy,
    Raw,
}

impl Format {
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "gguf" => Some(Self::Gguf),
            "safetensors" => Some(Self::Safetensors),
            "nexus" | "nxt" => Some(Self::NexusTernary),
            "nxm" => Some(Self::NxmV2),
            "onnx" => Some(Self::Onnx),
            "pt" | "pth" => Some(Self::Pytorch),
            "npz" => Some(Self::Numpy),
            "bin" => Some(Self::Raw),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Gguf => "gguf",
            Self::Safetensors => "safetensors",
            Self::NexusTernary => "nexus-ternary",
            Self::NxmV2 => "nxm-v2",
            Self::Onnx => "onnx",
            Self::Pytorch => "pytorch",
            Self::Numpy => "numpy",
            Self::Raw => "raw",
        }
    }

    /// Whether the converter can consume this container.
    pub fn convertible(self) -> bool {
        !matches!(self, Self::NexusTernary | Self::NxmV2)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelFile {
    pub name: String,
    pub path: PathBuf,
    pub format: Format,
    pub bytes: u64,
    pub convertible: bool,
}

fn is_moe_active_tag(n: &str) -> bool {
    n.split(['-', '_', '.', ' ']).any(|tok| {
        if let Some(rest) = tok.strip_prefix('a') {
            let trimmed = rest.strip_suffix('b').unwrap_or(rest);
            !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        } else {
            false
        }
    })
}

/// Advisory architecture hint from the file name (authoritative answer comes
/// from the IR inspector once the container is opened).
pub fn arch_hint(name: &str) -> &'static str {
    let n = name.to_ascii_lowercase();
    if n.contains("mamba") || n.contains("ssm") {
        "mamba"
    } else if n.contains("moe") || n.contains("mixtral") || is_moe_active_tag(&n) {
        "moe"
    } else if n.contains("qwen") {
        "qwen"
    } else if n.contains("llama") {
        "llama"
    } else if n.contains("phi") {
        "phi"
    } else if n.contains("gemma") {
        "gemma"
    } else if n.contains("mistral") {
        "mistral"
    } else if n.contains("deepseek") {
        "deepseek"
    } else {
        "unknown"
    }
}

const MAX_DEPTH: usize = 6;
const MAX_ENTRIES: usize = 5_000;

/// Walk `root` and collect model files. Errors are collected, never panicked.
pub fn scan_root(root: &Path) -> (Vec<ModelFile>, Vec<String>) {
    let mut models = Vec::new();
    let mut errors = Vec::new();
    let mut visited = 0usize;
    walk(root, 0, &mut models, &mut errors, &mut visited);
    (models, errors)
}

fn walk(
    dir: &Path,
    depth: usize,
    models: &mut Vec<ModelFile>,
    errors: &mut Vec<String>,
    visited: &mut usize,
) {
    if depth > MAX_DEPTH || *visited >= MAX_ENTRIES {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            errors.push(format!("{}: {error}", dir.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        if *visited >= MAX_ENTRIES {
            return;
        }
        *visited += 1;
        let path = entry.path();
        // Never follow symlinks: the scan stays inside the configured roots.
        if entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
            continue;
        }
        if path.is_dir() {
            walk(&path, depth + 1, models, errors, visited);
            continue;
        }
        let Some(format) = Format::from_path(&path) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            errors.push(format!("{}: metadata unavailable", path.display()));
            continue;
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        models.push(ModelFile {
            name,
            path: path.clone(),
            format,
            bytes: meta.len(),
            convertible: format.convertible(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_known_containers() {
        assert_eq!(Format::from_path(Path::new("a.gguf")), Some(Format::Gguf));
        assert_eq!(Format::from_path(Path::new("b.safetensors")), Some(Format::Safetensors));
        assert_eq!(Format::from_path(Path::new("c.nexus")), Some(Format::NexusTernary));
        assert_eq!(Format::from_path(Path::new("d.nxm")), Some(Format::NxmV2));
        assert_eq!(Format::from_path(Path::new("README.md")), None);
    }

    #[test]
    fn only_unconverted_formats_are_convertible() {
        assert!(Format::Gguf.convertible());
        assert!(!Format::NexusTernary.convertible());
        assert!(!Format::NxmV2.convertible());
        assert_eq!(Format::NexusTernary.id(), "nexus-ternary");
        assert_eq!(Format::NxmV2.id(), "nxm-v2");
    }

    #[test]
    fn architecture_hints_are_advisory() {
        assert_eq!(arch_hint("mamba-2.8b.safetensors"), "mamba");
        assert_eq!(arch_hint("mixtral-8x7b.gguf"), "moe");
        assert_eq!(arch_hint("Qwen3-30B-A3B.gguf"), "moe");
        assert_eq!(arch_hint("Qwen2.5-7B-Instruct-AWQ.safetensors"), "qwen");
        assert_eq!(arch_hint("llama-3.2-3b-alpha.gguf"), "llama");
        assert_eq!(arch_hint("weights.gguf"), "unknown");
    }

    #[test]
    fn scanning_a_missing_root_reports_an_error() {
        let (models, errors) = scan_root(Path::new("/definitely/not/here"));
        assert!(models.is_empty());
        assert_eq!(errors.len(), 1);
    }
}
