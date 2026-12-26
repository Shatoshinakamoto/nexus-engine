// =============================================================================
// File: crates/nexus-runtime/src/error.rs
// Purpose: Structured error definitions (`RuntimeError` and `Result<T>`) for
//          the native `.nexus` v1 inference engine, hardware tiering planner,
//          tokenizer, sampler, and HTTP/SSE server.
// Inputs/Outputs: Maps I/O, format, kernel, input-validation, path-security,
//                 and serialization failures into clean diagnostic errors.
// Trust Boundaries: Untrusted `.nexus` model files, HTTP JSON requests, and
//                   filesystem paths supplied to CLI/API endpoints.
// Security Controls:
//   - NIST SP 800-53 SI-11 (Error Handling): Structured error variants avoid
//     leaking stack traces or sensitive filesystem internals to HTTP clients.
//   - OWASP ASVS L2 V7.4 (Error Handling) & V5.1 (Input Validation).
//   - CWE-209 (Generation of Error Message Containing Sensitive Information): `without_folders` takes the folders
//     out of an error before a client sees it. CWE-22 (Path Traversal), CWE-400 (Resource Exhaustion).
// Dependencies: `thiserror`, `serde_json`, `nexus-ollama`, `nexus-ternary-kernels`.
// =============================================================================

use std::path::Path;
use thiserror::Error;

/// Unified error type for `nexus-runtime` engine, CLI, and HTTP server operations.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// Filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Malformed `.nexus` container, missing required tensor, or shape mismatch.
    #[error("Model format error: {0}")]
    Format(String),

    /// Underlying Track 2 compute kernel failure.
    #[error("Kernel error: {0}")]
    Kernel(#[from] nexus_ternary_kernels::TernaryError),

    /// Upstream model loader/compiler failure from `nexus-ollama`.
    #[error("Model container error: {0}")]
    Container(#[from] nexus_ollama::Error),

    /// Invalid caller input (empty prompt, invalid sampling parameters, context overflow).
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Requested model name or file was not found.
    #[error("Model not found: {0}")]
    ModelNotFound(String),

    /// Security policy violation (path traversal `CWE-22`, resource cap `CWE-400`).
    #[error("Security violation: {0}")]
    Security(String),

    /// JSON serialization or deserialization error.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Convenience result alias for `nexus-runtime`.
pub type Result<T> = std::result::Result<T, RuntimeError>;

impl RuntimeError {
    /// This error with the folders above `path` taken out of its text, so that only file names are left.
    ///
    /// The model readers name the file they were reading with its whole path. That helps on the command line, but in
    /// an HTTP answer it tells every client where the person keeps files, and often the person's user name.
    ///
    /// * `path` - the file or folder that was being read. A shard beside it is cut the same way, because both have
    ///   the same folders above them.
    ///
    /// SECURITY: used where a model is opened for a request (CWE-209, NIST SI-11). The kind of the error stays the
    /// same, so the HTTP status does too.
    pub(crate) fn without_folders(self, path: &Path) -> Self {
        use nexus_ollama::Error as Model;
        let cut = |text: String| cut_folders(text, path);
        match self {
            Self::Format(m) => Self::Format(cut(m)),
            Self::InvalidInput(m) => Self::InvalidInput(cut(m)),
            Self::ModelNotFound(m) => Self::ModelNotFound(cut(m)),
            Self::Security(m) => Self::Security(cut(m)),
            Self::Container(e) => Self::Container(match e {
                Model::Format(m) => Model::Format(cut(m)),
                Model::Unsupported(m) => Model::Unsupported(cut(m)),
                Model::Digest {
                    what,
                    expected,
                    actual,
                } => Model::Digest {
                    what: cut(what),
                    expected,
                    actual,
                },
                Model::NotFound(m) => Model::NotFound(cut(m)),
                Model::Security(m) => Model::Security(cut(m)),
                Model::Kernel(m) => Model::Kernel(cut(m)),
                // The operating system's own error texts name no file.
                other @ (Model::Io(_) | Model::Json(_)) => other,
            }),
            other @ (Self::Io(_) | Self::Kernel(_) | Self::Serialization(_)) => other,
        }
    }
}

/// `text` without the folders above `path`, the longest first.
fn cut_folders(mut text: String, path: &Path) -> String {
    for dir in path.ancestors().skip(1).filter_map(Path::to_str) {
        // Windows writes a resolved path with `\\?\` in front, a listed one without: look for both.
        let plain = dir.strip_prefix(r"\\?\").unwrap_or(dir);
        let plain = plain.trim_end_matches(['/', '\\']);
        if !plain.is_empty() {
            text = cut_folder(&text, &format!(r"\\?\{plain}"));
            text = cut_folder(&text, plain);
        }
    }
    text
}

/// `text` without `dir` where a file name follows it. Only a whole path counts: `/models` is cut from
/// `'/models/a.nxm'`, but not from `/nexus/models/inspect` or `/models2/a.nxm`.
fn cut_folder(text: &str, dir: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(dir) {
        let (before, found) = rest.split_at(at);
        out.push_str(before);
        let after = &found[dir.len()..];
        let inside_a_path = out
            .ends_with(|c: char| c.is_alphanumeric() || matches!(c, '/' | '\\' | '.' | '_' | '-'));
        match after.strip_prefix(['/', '\\']) {
            Some(name) if !inside_a_path => rest = name,
            _ => {
                out.push_str(dir);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SECURITY: an answer names the file, never the folders above it (CWE-209).
    #[test]
    fn errors_lose_the_folders_of_the_model() {
        let path = Path::new("/home/ann/models/pack.nxm");
        let err = RuntimeError::InvalidInput(
            "Model '/home/ann/models/pack.nxm' has no text weights (see /nexus/models/inspect)"
                .into(),
        );
        assert_eq!(
            err.without_folders(path).to_string(),
            "Invalid input: Model 'pack.nxm' has no text weights (see /nexus/models/inspect)"
        );
        // Another file below the same home folder does not give the user name away either.
        let err = RuntimeError::Container(nexus_ollama::Error::NotFound(
            "/home/ann/store/manifest.json".into(),
        ));
        assert_eq!(
            err.without_folders(path).to_string(),
            "Model container error: not found: store/manifest.json"
        );
        let err = RuntimeError::Container(nexus_ollama::Error::Digest {
            what: "/home/ann/models/pack.nxm".into(),
            expected: "a".into(),
            actual: "b".into(),
        });
        assert!(matches!(
            err.without_folders(path),
            RuntimeError::Container(nexus_ollama::Error::Digest { what, .. }) if what == "pack.nxm"
        ));
    }

    /// Only whole paths are cut, in both ways Windows writes them, and nothing else changes.
    #[test]
    fn only_whole_paths_are_cut() {
        for (text, dir, left) in [
            ("'/models/a' /api/models/a", "/models", "'a' /api/models/a"),
            (
                "/models2/a and /models",
                "/models",
                "/models2/a and /models",
            ),
            (r"'C:\People\ann\m.nxm'", r"C:\People\ann", "'m.nxm'"),
        ] {
            assert_eq!(cut_folder(text, dir), left);
        }
        // A resolved Windows path starts with `\\?\`; both forms of the folder are found.
        assert_eq!(
            cut_folder(r"'\\?\C:\People\ann\m.nxm'", r"\\?\C:\People\ann"),
            "'m.nxm'"
        );
        assert_eq!(
            cut_folders("no path here".into(), Path::new("/models/a.nxm")),
            "no path here"
        );
        assert_eq!(
            cut_folders("'models/a.nxm'".into(), Path::new("models/a.nxm")),
            "'a.nxm'"
        );
    }
}
