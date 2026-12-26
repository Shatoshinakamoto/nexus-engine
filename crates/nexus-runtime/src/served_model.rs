//! File: crates/nexus-runtime/src/served_model.rs
//!
//! Security summary: CWE-22, CWE-59, CWE-345, CWE-367, CWE-200, CWE-209, NIST SI-7, SI-10 (details below).
//!
//! Purpose: one answer to "which file is the model that the server calls NAME?" for everything that ties data to the
//! exact bytes of a model: adapter updates and their generations (NT-05), and community adapters (community sharing
//! hub plan row CSH-60). A chat request can name a compiled container (`.nexus`, `.nxm`, `.dbrt`) or a model that is
//! loaded directly (GGUF, safetensors, llamafile, Ollama, LM Studio, the NEXUS library). Adapters used to work for
//! `.nexus` files only, although the engine itself runs an adapter on every one of them.
//!
//! Inputs/outputs and trust boundaries: a model name from a request (untrusted); model files of the person (local,
//! read-only). Output: the file, its identity (SHA-256) and the opened model.
//!
//! Security controls:
//! - A name is never joined into a path (CWE-22): containers go through `resolve_model_path` (allow-listed name,
//!   containment after resolving links, CWE-59), direct models are looked up by name in the runtime's own list.
//! - The identity covers every byte of the model (NIST SI-7, CWE-345). For directly loaded models it is cached by
//!   size and change time (`direct_identity`); a file that changes while it is read is refused (CWE-367).
//! - Errors name no folder (CWE-200, CWE-209).
//!
//! Dependencies: nexus-ollama (container and direct readers), the runtime's own resolvers. No new package.

use std::path::{Path, PathBuf};

use nexus_ollama::NexusFile;

use crate::direct_identity::{model_identity, IdentityMode};
use crate::direct_load::{open_direct_model, resolve_direct_name, DirectModel, DirectSource};
use crate::error::{Result, RuntimeError};
use crate::server::{resolve_model_path, validate_model_name};

/// The model behind a server model name.
#[derive(Debug, Clone)]
pub enum ServedModel {
    /// A `.nexus`, `.nxm` or `.dbrt` file in the models folder.
    Container(PathBuf),
    /// A model that is loaded directly from its own format.
    Direct(DirectModel),
}

impl ServedModel {
    /// Finds the model called `name`, in the order a chat request uses: a container in the models folder first, then
    /// the list of directly loadable models.
    ///
    /// # Errors
    /// `ModelNotFound` when no model has that name, `Security` for a name or a link that leaves the models folder.
    ///
    /// # Security
    /// The name is checked against an allow-list of characters and is only compared with names the runtime listed
    /// itself (CWE-22).
    pub fn find(models_dir: &Path, name: &str) -> Result<Self> {
        match resolve_model_path(models_dir, name) {
            Ok(p) => Ok(Self::Container(p)),
            Err(RuntimeError::ModelNotFound(msg)) => {
                resolve_direct_name(models_dir, &validate_model_name(name)?)
                    .map(Self::Direct)
                    .ok_or(RuntimeError::ModelNotFound(msg))
            }
            Err(e) => Err(e),
        }
    }

    /// [`Self::find`] with a list of the direct models that the caller has read already, for looking up many names.
    /// `None` when no model has that name.
    ///
    /// Security: for showing and grading only. A caller that loads or changes something uses [`Self::find`], which
    /// also checks again where a folder entry really is.
    pub(crate) fn find_in(models_dir: &Path, direct: &[DirectModel], name: &str) -> Option<Self> {
        if let Ok(p) = resolve_model_path(models_dir, name) {
            return Some(Self::Container(p));
        }
        let m = direct.iter().find(|m| m.name == name)?;
        Some(Self::Direct(m.clone()))
    }

    /// The name a person knows the model by: the file name of a container, the model's own name in Ollama or LM Studio
    /// with the app behind it, the file name of a model that lies directly in the models folder, else the served
    /// name.
    ///
    /// * `name` - the served name.
    pub fn shown(&self, name: &str) -> String {
        match self {
            Self::Container(p) => p
                .file_name()
                .map_or_else(|| name.to_string(), |f| f.to_string_lossy().into_owned()),
            Self::Direct(m) => match m.source {
                DirectSource::Ollama => format!("{} (Ollama)", m.label),
                DirectSource::Lmstudio => format!("{} (LM Studio)", m.label),
                // `small.gguf` says more than `small`; for a model in a subfolder the served name says where it is.
                _ if m.path.file_stem().is_some_and(|s| s == name) => m.label.clone(),
                _ => name.to_string(),
            },
        }
    }

    /// The file (or folder) of the model.
    pub fn path(&self) -> &Path {
        match self {
            Self::Container(p) => p,
            Self::Direct(m) => &m.path,
        }
    }

    /// The SHA-256 that adapters and records name this model by (lowercase hex).
    ///
    /// A single file has its own SHA-256, so the answer equals `sha256sum`; a model of several files has the digest
    /// over all of them (`direct_identity::set_identity`).
    ///
    /// # Errors
    /// A plain sentence: an unreadable or changing file, or a model kind without an identity (NXDB model folders).
    ///
    /// # Security
    /// Every byte of the model is covered (NIST SI-7). The cached value of a direct model counts only while size and
    /// change time of each file are the same.
    pub fn identity(&self, models_dir: &Path) -> std::result::Result<String, String> {
        match self {
            Self::Container(p) => crate::lora_overlay::file_sha256(p)
                .map_err(|_| "the model could not be read".to_string()),
            // An NXDB model folder is rebuilt from partitions and has no file set to hash.
            Self::Direct(m) if m.source == DirectSource::Nxdb => {
                Err("adapters are not available for NXDB model folders".into())
            }
            Self::Direct(m) => model_identity(models_dir, &m.path, IdentityMode::Digest)
                .ok()
                .flatten()
                .ok_or_else(|| "the model could not be read".to_string()),
        }
    }

    /// Opens the model file without building an engine: enough to read its layers, for example to fit an adapter.
    ///
    /// The weights of a container are not checked against their recorded digest here. An engine load still does that
    /// before it answers anything.
    ///
    /// # Errors
    /// Unreadable or malformed files; a container without weights for text generation. SECURITY: the text names the
    /// file without its folders (CWE-209).
    pub fn open(&self, models_dir: &Path) -> Result<NexusFile> {
        match self {
            Self::Container(p) => crate::engine::open_container(p, false).map(|(f, _)| f),
            Self::Direct(m) => open_direct_model(models_dir, m),
        }
        .map_err(|e| e.without_folders(self.path()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("nexus-served-model-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A GGUF header (version 3) without tensors: enough for the lister and the identity.
    fn gguf() -> Vec<u8> {
        let mut o = b"GGUF".to_vec();
        o.extend_from_slice(&3u32.to_le_bytes());
        o.extend_from_slice(&[0u8; 16]);
        o
    }

    #[test]
    fn a_name_finds_the_container_first_and_then_the_direct_model() {
        let d = scratch("find");
        std::fs::write(d.join("small.gguf"), gguf()).unwrap();
        let ServedModel::Direct(m) = ServedModel::find(&d, "small").unwrap() else {
            panic!("a GGUF file is loaded directly");
        };
        assert_eq!(m.label, "small.gguf");
        let by_file = ServedModel::find(&d, "small").unwrap();
        // The identity of one file is its own SHA-256, as `sha256sum` prints it.
        assert_eq!(
            by_file.identity(&d).unwrap(),
            crate::lora_overlay::file_sha256(&d.join("small.gguf")).unwrap()
        );
        // A chat request for `small` would now load the container, so the adapter must belong to that one.
        std::fs::write(d.join("small.nexus"), b"not a real container").unwrap();
        let c = ServedModel::find(&d, "small").unwrap();
        assert!(matches!(c, ServedModel::Container(_)));
        assert_eq!(c.path().file_name().unwrap(), "small.nexus");
        assert!(c.open(&d).is_err(), "a damaged container is refused");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_model_is_shown_by_the_name_a_person_knows() {
        let direct = |source, name: &str, label: &str, path: &str| {
            ServedModel::Direct(DirectModel {
                name: name.into(),
                source,
                label: label.into(),
                size_bytes: 1,
                path: PathBuf::from(path),
                licence_text: None,
            })
        };
        let shown = |m: ServedModel, name: &str| m.shown(name);
        assert_eq!(
            shown(ServedModel::Container("/m/a.nexus".into()), "a"),
            "a.nexus"
        );
        assert_eq!(
            shown(
                direct(DirectSource::Gguf, "small", "small.gguf", "/m/small.gguf"),
                "small"
            ),
            "small.gguf"
        );
        let deep = direct(DirectSource::Gguf, "p__m__f", "f.gguf", "/m/p/m/f.gguf");
        assert_eq!(shown(deep, "p__m__f"), "p__m__f");
        let blob = direct(
            DirectSource::Ollama,
            "ollama--qwen2.5--0.5b",
            "qwen2.5:0.5b",
            "/o/blobs/sha256-ab",
        );
        assert_eq!(
            shown(blob, "ollama--qwen2.5--0.5b"),
            "qwen2.5:0.5b (Ollama)"
        );
    }

    #[test]
    fn a_name_is_looked_up_in_a_list_the_same_way() {
        let d = scratch("in");
        std::fs::write(d.join("small.gguf"), gguf()).unwrap();
        let list = crate::direct_load::list_direct_models(&d);
        let direct = ServedModel::find_in(&d, &list, "small").unwrap();
        assert!(matches!(direct, ServedModel::Direct(_)));
        assert!(ServedModel::find_in(&d, &list, "missing").is_none());
        assert!(ServedModel::find_in(&d, &list, "../small").is_none());
        std::fs::write(d.join("small.nxm"), b"x").unwrap();
        let now = ServedModel::find_in(&d, &list, "small").unwrap();
        assert!(matches!(now, ServedModel::Container(_)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn names_cannot_leave_the_models_folder_and_errors_show_no_folder() {
        let d = scratch("names");
        std::fs::write(d.join("../nexus-served-outside.gguf"), gguf()).unwrap();
        for bad in [
            "../nexus-served-outside",
            "..",
            "/etc/passwd",
            "a/b",
            "c:x",
            "",
            "missing",
            "a\0b",
        ] {
            let e = ServedModel::find(&d, bad).unwrap_err().to_string();
            assert!(!e.contains(d.to_str().unwrap()), "{e}");
        }
        let _ = std::fs::remove_file(d.join("../nexus-served-outside.gguf"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_changed_file_gets_another_identity() {
        let d = scratch("changed");
        let f = d.join("m.gguf");
        std::fs::write(&f, gguf()).unwrap();
        let m = ServedModel::find(&d, "m").unwrap();
        let before = m.identity(&d).unwrap();
        let mut more = gguf();
        more.push(1);
        std::fs::write(&f, more).unwrap();
        assert_ne!(m.identity(&d).unwrap(), before);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(m.identity(&d).unwrap_err(), "the model could not be read");
        let _ = std::fs::remove_dir_all(&d);
    }
}
