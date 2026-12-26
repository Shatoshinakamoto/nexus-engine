// =============================================================================
// File: crates/nexus-runtime/src/models_folder_file.rs
// Purpose: One rule for every route that is given the path of a file to read into a store or a container: the file
//          must be a plain file inside the models folder.
// Inputs:  The models folder and a path written by the caller: a file name, a path inside the models folder, or the
//          full path of a file inside the models folder.
// Outputs: The real path of the file, with all links resolved, or `NotInModelsFolder`.
// Trust boundary: HTTP client -> file system. The path is untrusted; the models folder is set by the owner.
// Security controls:
//   - CWE-22 / CWE-73: `..` is refused, and the real path of the file must start with the real path of the models
//     folder. Before this rule a caller could name any file on the computer and have it copied into the store.
//   - CWE-59: links are resolved first, so a link inside the models folder that points outside it is refused.
//   - CWE-918: a network or device path (`\\host\share`, `//host/share`, `\\?\`, `\\.\`) is refused by its text,
//     before anything opens it. Windows signs in to a file server by itself when such a path is opened.
//   - CWE-203: there is one answer for every refusal, so a caller cannot learn which files exist elsewhere.
//   - NIST SP 800-53 AC-3 (access enforcement) and SI-10 (input validation).
// Dependencies: std, and `nexus_ollama::composite_v21::ComponentSource` for the composite routes.
// =============================================================================

use nexus_ollama::composite_v21::ComponentSource;
use std::path::{Component, Path, PathBuf};

/// Longest path a caller may send, in bytes (CWE-400).
const MAX_PATH_BYTES: usize = 4096;

/// The one refusal of this module. The text names no path and gives no reason (CWE-203, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotInModelsFolder;

impl std::fmt::Display for NotInModelsFolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the file must be a plain file inside the models folder: give its name or path there",
        )
    }
}

/// Finds the file a caller named and returns its real path.
///
/// * `models_dir` - the owner's models folder.
/// * `raw` - a file name, a path inside the models folder, or the full path of a file inside it.
///
/// # Errors
/// [`NotInModelsFolder`] for an empty or too long path, a NUL byte, `..`, a network or device path, a path or link
/// that leads outside the models folder, a folder, and a file that does not exist.
///
/// # Security
/// CWE-22, CWE-59, CWE-73, CWE-918 (see the file header). The file could still be exchanged between this check and
/// the moment it is opened (CWE-367); that needs write access to the models folder itself.
pub(crate) fn resolve(models_dir: &Path, raw: &str) -> Result<PathBuf, NotInModelsFolder> {
    let text = raw.trim();
    if text.is_empty() || text.len() > MAX_PATH_BYTES || text.contains('\0') {
        return Err(NotInModelsFolder);
    }
    // SECURITY: decided on the text alone, before the file system is asked (CWE-918).
    if crate::direct_load::is_network_path(text) {
        return Err(NotInModelsFolder);
    }
    let path = Path::new(text);
    let allowed = if path.is_absolute() {
        !path.components().any(|c| matches!(c, Component::ParentDir))
    } else {
        // SECURITY: names only. This also refuses `C:name` and `\name`, which Windows reads as places outside the
        // folder although they are not absolute paths (CWE-22).
        path.components().all(|c| matches!(c, Component::Normal(_)))
    };
    if !allowed {
        return Err(NotInModelsFolder);
    }
    let root = models_dir.canonicalize().map_err(|_| NotInModelsFolder)?;
    // `join` keeps an absolute path as it is.
    let file = root
        .join(path)
        .canonicalize()
        .map_err(|_| NotInModelsFolder)?;
    // SECURITY: compared after all links are resolved, on both sides (CWE-22, CWE-59).
    if file.starts_with(&root) && file.is_file() {
        Ok(file)
    } else {
        Err(NotInModelsFolder)
    }
}

/// [`resolve`], and a refusal is written to the security event log (NIST SP 800-53 AU-2).
///
/// * `component` - the part of the runtime that asked, for the log.
///
/// # Security
/// The log entry holds fixed words only, never the path (CWE-532).
pub(crate) fn resolve_logged(
    models_dir: &Path,
    raw: &str,
    component: &str,
) -> Result<PathBuf, NotInModelsFolder> {
    resolve(models_dir, raw).inspect_err(|_| {
        crate::security_events::record(
            crate::security_events::EventKind::Refusal,
            component,
            "path-outside-models-folder",
            "a file path that is not a plain file inside the models folder was refused",
        );
    })
}

/// Applies [`resolve_logged`] to every file a composite component would pack, and stores the real paths back.
/// Linked files are left as they are: the component store checks them against its own approved folders.
///
/// # Errors
/// [`NotInModelsFolder`] when one of the files is refused; `source` may then be partly rewritten and must not be used.
pub(crate) fn confine_component(
    models_dir: &Path,
    source: &mut ComponentSource,
) -> Result<(), NotInModelsFolder> {
    let confine = |p: &mut PathBuf| -> Result<(), NotInModelsFolder> {
        let text = p.to_str().ok_or(NotInModelsFolder)?;
        let real = resolve_logged(models_dir, text, "composites")?;
        *p = real;
        Ok(())
    };
    match source {
        ComponentSource::PackedFile(p) => confine(p),
        ComponentSource::PackedFileSet(files) => files.iter_mut().try_for_each(confine),
        ComponentSource::LinkedFile { .. } | ComponentSource::LinkedFileSet { .. } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A models folder with one file and a sub-folder, beside a folder that callers must not reach.
    struct Rig {
        base: PathBuf,
        models: PathBuf,
        outside: PathBuf,
    }

    impl Rig {
        fn new(tag: &str) -> Self {
            let base = std::env::temp_dir().join(format!("nexus_mff_{tag}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let models = base.join("models");
            std::fs::create_dir_all(models.join("sub")).unwrap();
            std::fs::write(models.join("in.bin"), b"inside").unwrap();
            std::fs::write(models.join("sub").join("deep.bin"), b"deep").unwrap();
            let outside = base.join("private.txt");
            std::fs::write(&outside, b"private").unwrap();
            Self {
                base,
                models,
                outside,
            }
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn files_inside_the_models_folder_are_found() {
        let r = Rig::new("ok");
        let want = r.models.join("in.bin").canonicalize().unwrap();
        assert_eq!(resolve(&r.models, "in.bin"), Ok(want.clone()));
        assert_eq!(resolve(&r.models, " in.bin "), Ok(want.clone()));
        let full = r.models.join("in.bin");
        assert_eq!(resolve(&r.models, full.to_str().unwrap()), Ok(want));
        let deep = r.models.join("sub").join("deep.bin");
        assert_eq!(
            resolve(&r.models, "sub/deep.bin"),
            Ok(deep.canonicalize().unwrap())
        );
    }

    #[test]
    fn everything_else_gets_the_same_refusal() {
        let r = Rig::new("bad");
        let full = |p: PathBuf| p.to_str().unwrap().to_string();
        let long = "a".repeat(MAX_PATH_BYTES + 1);
        let bad = [
            String::new(),
            "  ".into(),
            long,
            "in.bin\0".into(),
            // `..`, also where the result would be inside again.
            "..".into(),
            "../private.txt".into(),
            "sub/../in.bin".into(),
            full(r.models.join("..").join("private.txt")),
            // A full path outside: a file that exists and one that does not.
            full(r.outside.clone()),
            full(r.base.join("no-such-file")),
            // Network and device paths.
            r"\\files.example\share\in.bin".into(),
            "//files.example/share/in.bin".into(),
            r"\\?\C:\in.bin".into(),
            r"\\.\pipe\in".into(),
            // Windows reads these two as places outside the folder; elsewhere they are names that do not exist.
            "C:in.bin".into(),
            r"\in.bin".into(),
            // Not a file, and not there.
            "sub".into(),
            ".".into(),
            full(r.models.clone()),
            "missing.bin".into(),
        ];
        for path in &bad {
            assert_eq!(resolve(&r.models, path), Err(NotInModelsFolder), "{path}");
        }
        // The text of the refusal names no path.
        let text = NotInModelsFolder.to_string();
        assert!(!text.contains("private"));
        assert!(!text.contains(r.base.to_str().unwrap()));
    }

    #[test]
    fn a_models_folder_that_is_missing_refuses_everything() {
        let r = Rig::new("nodir");
        let gone = r.base.join("gone");
        let full = r.models.join("in.bin");
        assert_eq!(resolve(&gone, "in.bin"), Err(NotInModelsFolder));
        assert_eq!(
            resolve(&gone, full.to_str().unwrap()),
            Err(NotInModelsFolder)
        );
    }

    #[cfg(unix)]
    #[test]
    fn links_that_lead_outside_are_refused() {
        use std::os::unix::fs::symlink;
        let r = Rig::new("link");
        symlink(&r.outside, r.models.join("file-link")).unwrap();
        symlink(&r.base, r.models.join("folder-link")).unwrap();
        symlink(r.models.join("in.bin"), r.models.join("own-link")).unwrap();
        assert_eq!(resolve(&r.models, "file-link"), Err(NotInModelsFolder));
        assert_eq!(
            resolve(&r.models, "folder-link/private.txt"),
            Err(NotInModelsFolder)
        );
        // A link to a file of the models folder itself is fine, and the real file is returned.
        assert_eq!(
            resolve(&r.models, "own-link"),
            Ok(r.models.join("in.bin").canonicalize().unwrap())
        );
    }

    #[test]
    fn every_packed_file_of_a_component_is_checked() {
        let r = Rig::new("comp");
        let real = r.models.join("in.bin").canonicalize().unwrap();
        let mut one = ComponentSource::PackedFile("in.bin".into());
        assert_eq!(confine_component(&r.models, &mut one), Ok(()));
        assert!(matches!(&one, ComponentSource::PackedFile(p) if *p == real));

        let mut out = ComponentSource::PackedFile(r.outside.clone());
        assert_eq!(
            confine_component(&r.models, &mut out),
            Err(NotInModelsFolder)
        );
        // One bad file in a set refuses the whole set.
        let mut set = ComponentSource::PackedFileSet(vec!["in.bin".into(), r.outside.clone()]);
        assert_eq!(
            confine_component(&r.models, &mut set),
            Err(NotInModelsFolder)
        );
    }
}
